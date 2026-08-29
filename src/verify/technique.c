#include "verify/technique.h"

#include "synthetic/donors.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef struct selected_traces {
    const verifier_trace_t *items[3];
    const char *names[3];
    size_t count;
} selected_traces_t;

typedef struct checked_interval {
    uintptr_t start;
    uintptr_t end;
    int present;
} checked_interval_t;

typedef struct inferred_synthetic_run {
    uintptr_t mapping_start;
    uintptr_t mapping_end;
    uintptr_t first_record;
    size_t record_count;
    synthetic_frame_record_t records[SYNTHETIC_PLAN_MAX_FRAMES];
} inferred_synthetic_run_t;

static int evidence_set(verifier_technique_evidence_t *evidence, int passed,
                        const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static int evidence_set(verifier_technique_evidence_t *evidence, int passed,
                        const char *format, ...) {
    va_list arguments;

    evidence->passed = passed;
    va_start(arguments, format);
    vsnprintf(evidence->reason, sizeof(evidence->reason), format, arguments);
    va_end(arguments);
    return passed;
}

static int selected_traces_open(const verifier_trace_set_t *traces,
                                selected_traces_t *selected) {
    if (traces == NULL || traces->frame_pointer == NULL ||
        traces->dwarf == NULL ||
        traces->frame_pointer == traces->dwarf ||
        (traces->sframe != NULL &&
         (traces->sframe == traces->frame_pointer ||
          traces->sframe == traces->dwarf)))
        return 0;

    *selected = (selected_traces_t){
        .items = {traces->frame_pointer, traces->dwarf, traces->sframe},
        .names = {"frame-pointer", "dwarf", "sframe"},
        .count = traces->sframe == NULL ? 2U : 3U,
    };
    for (size_t i = 0; i < selected->count; i++) {
        if (selected->items[i]->count == 0 ||
            selected->items[i]->count > VERIFIER_TRACE_MAX_FRAMES)
            return 0;
    }
    return 1;
}

static int checked_interval_open(uintptr_t base, size_t size,
                                 checked_interval_t *interval) {
    *interval = (checked_interval_t){0};
    if (base == 0 && size == 0)
        return 1;
    if (base == 0 || size == 0 || size > UINTPTR_MAX - base)
        return 0;
    *interval = (checked_interval_t){
        .start = base,
        .end = base + size,
        .present = 1,
    };
    return 1;
}

static int interval_contains_address(const checked_interval_t *interval,
                                     uintptr_t address) {
    return interval->present && address >= interval->start &&
           address < interval->end;
}

static int interval_contains_range(const checked_interval_t *interval,
                                   uintptr_t address, size_t size) {
    return interval->present && size <= UINTPTR_MAX - address &&
           address >= interval->start &&
           address + size <= interval->end;
}

static const process_mapping_t *mapping_for_interval(
    const process_maps_t *mappings, const checked_interval_t *interval,
    int exact) {
    const process_mapping_t *first;
    const process_mapping_t *last;

    if (!interval->present)
        return NULL;
    first = process_maps_find(mappings, interval->start);
    last = process_maps_find(mappings, interval->end - 1U);
    if (first == NULL || first != last)
        return NULL;
    if (exact &&
        (first->start != interval->start || first->end != interval->end))
        return NULL;
    return first;
}

static int mapping_is_rw_nonexec(const process_mapping_t *mapping) {
    return process_mapping_is_readable(mapping) &&
           process_mapping_is_writable(mapping) &&
           !process_mapping_is_executable(mapping);
}

static int mapping_is_anonymous_workspace(
    const process_mapping_t *mapping) {
    return mapping_is_rw_nonexec(mapping) && mapping->file.inode == 0 &&
           mapping->path[0] == '\0';
}

static int payload_interval_is_rx(const process_maps_t *mappings,
                                  const checked_interval_t *payload) {
    const process_mapping_t *mapping;

    if (!payload->present)
        return 1;
    mapping = mapping_for_interval(mappings, payload, 0);
    return mapping != NULL && mapping->file.inode == 0 &&
           mapping->path[0] == '\0' &&
           process_mapping_is_readable(mapping) &&
           process_mapping_is_executable(mapping) &&
           !process_mapping_is_writable(mapping);
}

static int same_mapping(const process_mapping_t *left,
                        const process_mapping_t *right) {
    return left != NULL && right != NULL && left->start == right->start &&
           left->end == right->end;
}

static int frame_states_equal(const verifier_trace_frame_t *left,
                              const verifier_trace_frame_t *right) {
    return left->ip == right->ip && left->sp == right->sp &&
           left->bp == right->bp && left->cfa == right->cfa;
}

static size_t common_outer_suffix(const selected_traces_t *selected) {
    size_t length = 0;

    for (;;) {
        const verifier_trace_t *first = selected->items[0];
        const verifier_trace_frame_t *reference;

        if (length == first->count)
            return length;
        reference = &first->frames[first->count - 1U - length];
        for (size_t i = 1; i < selected->count; i++) {
            const verifier_trace_t *trace = selected->items[i];

            if (length == trace->count ||
                !frame_states_equal(
                    reference,
                    &trace->frames[trace->count - 1U - length]))
                return length;
        }
        length++;
    }
}

static int traces_are_complete_and_file_backed(
    const process_maps_t *mappings, const selected_traces_t *selected,
    const checked_interval_t *payload,
    verifier_technique_evidence_t *evidence) {
    for (size_t trace_index = 0; trace_index < selected->count;
         trace_index++) {
        const verifier_trace_t *trace = selected->items[trace_index];

        if (!trace->complete)
            return evidence_set(evidence, 0, "%s walk is incomplete",
                                selected->names[trace_index]);
        for (size_t frame_index = 0; frame_index < trace->count;
             frame_index++) {
            uintptr_t ip = trace->frames[frame_index].ip;
            const process_mapping_t *mapping =
                process_maps_find(mappings, ip);

            if (interval_contains_address(payload, ip))
                return evidence_set(evidence, 0,
                                    "%s walk exposes the payload",
                                    selected->names[trace_index]);
            if (!process_mapping_is_file_backed_executable(mapping))
                return evidence_set(
                    evidence, 0,
                    "%s frame %zu is not file-backed executable",
                    selected->names[trace_index], frame_index);
        }
    }
    return 1;
}

static int read_frame_record(
    const process_maps_t *mappings,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    uintptr_t address, synthetic_frame_record_t *record) {
    synthetic_frame_record_t candidate;

    if (!process_maps_range_is_readable(mappings, address,
                                        sizeof(candidate)) ||
        !read_memory(read_context, address, &candidate, sizeof(candidate)))
        return 0;
    *record = candidate;
    return 1;
}

static int trace_states_avoid_interval(
    const selected_traces_t *selected, const checked_interval_t *interval,
    verifier_technique_evidence_t *evidence) {
    for (size_t trace_index = 0; trace_index < selected->count;
         trace_index++) {
        const verifier_trace_t *trace = selected->items[trace_index];

        for (size_t frame_index = 0; frame_index < trace->count;
             frame_index++) {
            uintptr_t sp = trace->frames[frame_index].sp;
            uintptr_t bp = trace->frames[frame_index].bp;
            uintptr_t cfa = trace->frames[frame_index].cfa;

            if ((sp != 0 && interval_contains_address(interval, sp)) ||
                (bp != 0 && interval_contains_address(interval, bp)) ||
                (cfa != 0 && interval_contains_address(interval, cfa)))
                return evidence_set(
                    evidence, 0,
                    "%s carries native-stack SP/BP/CFA state",
                    selected->names[trace_index]);
        }
    }
    return 1;
}

static int validate_desync(
    const process_maps_t *mappings, const selected_traces_t *selected,
    const checked_interval_t *native,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    verifier_technique_evidence_t *evidence) {
    const verifier_trace_t *trace = selected->items[0];
    size_t suffix = common_outer_suffix(selected);
    size_t first_suffix;
    size_t record_count = 0;

    for (size_t i = 0; i < selected->count; i++) {
        if (!interval_contains_address(native,
                                       selected->items[i]->frames[0].sp))
            return evidence_set(evidence, 0,
                                "%s SP is outside the native stack",
                                selected->names[i]);
    }
    if (suffix < VERIFIER_DESYNC_MIN_RECORD_COUNT + 1U)
        return evidence_set(evidence, 0,
                            "walkers lack a converged native suffix");

    first_suffix = trace->count - suffix;
    if (trace->frames[trace->count - 1U].bp != 0)
        return evidence_set(evidence, 0,
                            "converged native suffix lacks a zero RBP");

    for (size_t current_index = trace->count - 1U;
         current_index > first_suffix; current_index--) {
        const verifier_trace_frame_t *prior =
            &trace->frames[current_index - 1U];
        const verifier_trace_frame_t *current =
            &trace->frames[current_index];
        synthetic_frame_record_t observed;
        uintptr_t caller_sp;

        if (prior->bp > UINTPTR_MAX - sizeof(synthetic_frame_record_t))
            break;
        caller_sp = prior->bp + sizeof(synthetic_frame_record_t);
        if (!interval_contains_range(native, prior->bp,
                                     sizeof(observed)) ||
            prior->cfa != caller_sp || current->sp != caller_sp ||
            !read_frame_record(mappings, read_memory, read_context,
                               prior->bp, &observed) ||
            observed.next_rbp != current->bp ||
            observed.return_pc != current->ip)
            break;
        record_count++;
    }
    if (record_count < VERIFIER_DESYNC_MIN_RECORD_COUNT)
        return evidence_set(evidence, 0,
                            "converged native suffix has too few linked records");
    return evidence_set(evidence, 1,
                        "Desync converges through %zu native records",
                        record_count);
}

static int validate_plan_trace(
    const process_maps_t *mappings, const verifier_trace_t *trace,
    const char *trace_name, const synthetic_plan_t *plan,
    const checked_interval_t *workspace,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    verifier_technique_evidence_t *evidence) {
    size_t first_expected;

    if (trace->count <= plan->frame_count)
        return evidence_set(evidence, 0,
                            "%s lacks the planned Synthetic suffix",
                            trace_name);
    first_expected = trace->count - plan->frame_count;

    for (size_t i = 0; i < plan->frame_count; i++) {
        const verifier_trace_frame_t *prior =
            &trace->frames[first_expected + i - 1U];
        const verifier_trace_frame_t *current =
            &trace->frames[first_expected + i];
        const synthetic_frame_record_t *expected = &plan->records[i];
        synthetic_frame_record_t observed;
        uintptr_t record_address;
        uintptr_t caller_sp;
        size_t offset;

        if (i > SIZE_MAX / sizeof(*expected))
            return evidence_set(evidence, 0,
                                "%s plan offset overflows", trace_name);
        offset = i * sizeof(*expected);
        if (offset > UINTPTR_MAX - plan->synthetic_rbp)
            return evidence_set(evidence, 0,
                                "%s plan address overflows", trace_name);
        record_address = plan->synthetic_rbp + offset;
        if (record_address >
            UINTPTR_MAX - sizeof(synthetic_frame_record_t))
            return evidence_set(evidence, 0,
                                "%s record address overflows", trace_name);
        caller_sp = record_address + sizeof(synthetic_frame_record_t);

        if (!interval_contains_range(workspace, record_address,
                                     sizeof(observed)) ||
            prior->bp != record_address || prior->cfa != caller_sp ||
            current->sp != caller_sp ||
            current->ip != expected->return_pc ||
            current->bp != expected->next_rbp)
            return evidence_set(evidence, 0,
                                "%s diverges at Synthetic record %zu",
                                trace_name, i);
        if (!read_frame_record(mappings, read_memory, read_context,
                               record_address, &observed) ||
            observed.next_rbp != expected->next_rbp ||
            observed.return_pc != expected->return_pc)
            return evidence_set(evidence, 0,
                                "%s cannot prove Synthetic record %zu",
                                trace_name, i);
    }
    if (plan->records[plan->frame_count - 1U].next_rbp != 0 ||
        trace->frames[trace->count - 1U].bp != 0)
        return evidence_set(evidence, 0,
                            "%s Synthetic suffix does not terminate",
                            trace_name);
    return 1;
}

static int validate_synthetic_plan(
    const process_maps_t *mappings, const selected_traces_t *selected,
    const verifier_technique_expectation_t *expectation,
    const checked_interval_t *native,
    const checked_interval_t *requested_workspace,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    verifier_technique_evidence_t *evidence) {
    const synthetic_plan_t *plan = expectation->synthetic_plan;
    checked_interval_t workspace;
    const process_mapping_t *workspace_mapping;
    const process_mapping_t *native_mapping =
        mapping_for_interval(mappings, native, 1);

    if (!synthetic_plan_validate(plan) ||
        plan->donor_count < SYNTHETIC_DONOR_MIN_COUNT ||
        !checked_interval_open(plan->workspace_base, plan->workspace_size,
                               &workspace))
        return evidence_set(evidence, 0, "synthetic plan is invalid");
    if (!requested_workspace->present)
        return evidence_set(evidence, 0,
                            "planned Synthetic workspace is missing");
    if (requested_workspace->start != workspace.start ||
        requested_workspace->end != workspace.end)
        return evidence_set(evidence, 0,
                            "synthetic workspace disagrees with the plan");

    workspace_mapping = mapping_for_interval(mappings, &workspace, 0);
    if (!mapping_is_anonymous_workspace(workspace_mapping))
        return evidence_set(evidence, 0,
                            "planned workspace is not anonymous RW data");
    if (same_mapping(workspace_mapping, native_mapping))
        return evidence_set(evidence, 0,
                            "synthetic workspace is the native stack");
    if (!interval_contains_range(&workspace, plan->layout_address,
                                 plan->layout_size))
        return evidence_set(evidence, 0,
                            "synthetic layout exceeds its workspace");

    for (size_t i = 0; i < selected->count; i++) {
        if (!interval_contains_address(&workspace,
                                       selected->items[i]->frames[0].sp))
            return evidence_set(evidence, 0,
                                "%s SP is outside the Synthetic workspace",
                                selected->names[i]);
        if (!validate_plan_trace(mappings, selected->items[i],
                                 selected->names[i], plan, &workspace,
                                 read_memory, read_context, evidence))
            return 0;
    }
    if (!trace_states_avoid_interval(selected, native, evidence))
        return 0;
    return evidence_set(
        evidence, 1,
        "synthetic matches %zu planned donor/root records",
        plan->frame_count);
}

static int infer_synthetic_run(
    const process_maps_t *mappings, const verifier_trace_t *trace,
    const checked_interval_t *native,
    const checked_interval_t *requested_workspace,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    inferred_synthetic_run_t *run) {
    synthetic_frame_record_t reverse[SYNTHETIC_PLAN_MAX_FRAMES];
    const process_mapping_t *workspace_mapping = NULL;
    uintptr_t later_address = 0;
    uintptr_t first_record = 0;
    size_t count = 0;

    if (trace->count < 2 || trace->frames[trace->count - 1U].bp != 0)
        return 0;

    for (size_t current_index = trace->count - 1U; current_index > 0;
         current_index--) {
        const verifier_trace_frame_t *prior =
            &trace->frames[current_index - 1U];
        const verifier_trace_frame_t *current =
            &trace->frames[current_index];
        const process_mapping_t *mapping =
            process_maps_find(mappings, prior->bp);
        synthetic_frame_record_t observed;
        uintptr_t caller_sp;

        if (prior->bp == 0 ||
            prior->bp % SYNTHETIC_PLAN_FRAME_ALIGNMENT != 0 ||
            prior->bp > UINTPTR_MAX - sizeof(observed))
            break;
        caller_sp = prior->bp + sizeof(observed);
        if (count != 0 &&
            (prior->bp > UINTPTR_MAX - sizeof(observed) ||
             prior->bp + sizeof(observed) != later_address))
            break;
        if (!mapping_is_anonymous_workspace(mapping) ||
            (workspace_mapping != NULL &&
             !same_mapping(mapping, workspace_mapping)) ||
            interval_contains_range(native, prior->bp, sizeof(observed)) ||
            (requested_workspace->present &&
             !interval_contains_range(requested_workspace, prior->bp,
                                      sizeof(observed))) ||
            prior->cfa != caller_sp || current->sp != caller_sp ||
            !read_frame_record(mappings, read_memory, read_context,
                               prior->bp, &observed) ||
            observed.next_rbp != current->bp ||
            observed.return_pc != current->ip)
            break;
        if (count == SYNTHETIC_PLAN_MAX_FRAMES)
            return 0;

        workspace_mapping = mapping;
        later_address = prior->bp;
        first_record = prior->bp;
        reverse[count++] = observed;
    }

    if (count < SYNTHETIC_DONOR_MIN_COUNT || workspace_mapping == NULL ||
        reverse[0].next_rbp != 0 ||
        interval_contains_address(native, trace->frames[0].sp) ||
        trace->frames[0].sp < workspace_mapping->start ||
        trace->frames[0].sp >= workspace_mapping->end)
        return 0;
    if (requested_workspace->present) {
        const process_mapping_t *requested_mapping =
            mapping_for_interval(mappings, requested_workspace, 0);

        if (!same_mapping(workspace_mapping, requested_mapping) ||
            !interval_contains_address(requested_workspace,
                                       trace->frames[0].sp))
            return 0;
    }

    *run = (inferred_synthetic_run_t){
        .mapping_start = workspace_mapping->start,
        .mapping_end = workspace_mapping->end,
        .first_record = first_record,
        .record_count = count,
    };
    for (size_t i = 0; i < count; i++)
        run->records[i] = reverse[count - 1U - i];
    return 1;
}

static int inferred_runs_equal(const inferred_synthetic_run_t *left,
                               const inferred_synthetic_run_t *right) {
    if (left->mapping_start != right->mapping_start ||
        left->mapping_end != right->mapping_end ||
        left->first_record != right->first_record ||
        left->record_count != right->record_count)
        return 0;
    for (size_t i = 0; i < left->record_count; i++) {
        if (left->records[i].next_rbp != right->records[i].next_rbp ||
            left->records[i].return_pc != right->records[i].return_pc)
            return 0;
    }
    return 1;
}

static int validate_synthetic_inferred(
    const process_maps_t *mappings, const selected_traces_t *selected,
    const checked_interval_t *native,
    const checked_interval_t *workspace,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    verifier_technique_evidence_t *evidence) {
    inferred_synthetic_run_t reference;

    if (!infer_synthetic_run(mappings, selected->items[0], native, workspace,
                             read_memory, read_context, &reference))
        return evidence_set(evidence, 0,
                            "frame-pointer walk lacks a fabricated terminal run");
    for (size_t i = 1; i < selected->count; i++) {
        inferred_synthetic_run_t candidate;

        if (!infer_synthetic_run(mappings, selected->items[i], native,
                                 workspace, read_memory, read_context,
                                 &candidate))
            return evidence_set(evidence, 0,
                                "%s walk lacks a fabricated terminal run",
                                selected->names[i]);
        if (!inferred_runs_equal(&reference, &candidate))
            return evidence_set(evidence, 0,
                                "%s disagrees on the fabricated run",
                                selected->names[i]);
    }
    if (!trace_states_avoid_interval(selected, native, evidence))
        return 0;
    return evidence_set(evidence, 1,
                        "synthetic converges through %zu inferred records",
                        reference.record_count);
}

int verifier_technique_validate_direct(
    const process_maps_t *mappings, const verifier_trace_set_t *traces,
    const verifier_technique_expectation_t *expectation,
    verifier_technique_evidence_t *evidence) {
    selected_traces_t selected;
    checked_interval_t payload;
    const process_mapping_t *native_mapping = NULL;

    if (evidence == NULL) {
        errno = EINVAL;
        return 0;
    }
    memset(evidence, 0, sizeof(*evidence));
    if (mappings == NULL || expectation == NULL ||
        (mappings->count != 0 && mappings->entries == NULL) ||
        (expectation->technique != SPOOF_TECHNIQUE_DESYNC &&
         expectation->technique != SPOOF_TECHNIQUE_SYNTHETIC) ||
        !selected_traces_open(traces, &selected) ||
        !checked_interval_open(expectation->payload_rx_base,
                               expectation->payload_rx_size, &payload)) {
        errno = EINVAL;
        return evidence_set(evidence, 0, "invalid DIRECT evidence input");
    }

    for (size_t i = 0; i < selected.count; i++) {
        const process_mapping_t *mapping = process_maps_find(
            mappings, selected.items[i]->frames[0].sp);

        if (!mapping_is_rw_nonexec(mapping))
            return evidence_set(evidence, 0,
                                "%s SP is not in RW native stack data",
                                selected.names[i]);
        if (native_mapping == NULL)
            native_mapping = mapping;
        else if (!same_mapping(native_mapping, mapping))
            return evidence_set(evidence, 0,
                                "walkers disagree on the native stack");
    }
    evidence->native_stack_base = native_mapping->start;
    evidence->native_stack_size =
        (size_t)(native_mapping->end - native_mapping->start);

    if (!payload_interval_is_rx(mappings, &payload))
        return evidence_set(evidence, 0,
                            "expected payload interval is not anonymous RX");
    if (payload.present) {
        evidence->payload_rx_base = payload.start;
        evidence->payload_rx_size =
            (size_t)(payload.end - payload.start);
    }

    {
        int exposed = 0;
        const process_mapping_t *inferred_payload = NULL;

        for (size_t trace_index = 0; trace_index < selected.count;
             trace_index++) {
            const verifier_trace_t *trace = selected.items[trace_index];

            for (size_t frame_index = 0; frame_index < trace->count;
                 frame_index++) {
                uintptr_t ip = trace->frames[frame_index].ip;
                const process_mapping_t *mapping =
                    process_maps_find(mappings, ip);

                if (payload.present &&
                    interval_contains_address(&payload, ip)) {
                    exposed = 1;
                    continue;
                }
                if (!payload.present && mapping != NULL &&
                    mapping->file.inode == 0 && mapping->path[0] == '\0' &&
                    process_mapping_is_readable(mapping) &&
                    process_mapping_is_executable(mapping) &&
                    !process_mapping_is_writable(mapping)) {
                    if (inferred_payload == NULL)
                        inferred_payload = mapping;
                    else if (!same_mapping(inferred_payload, mapping))
                        return evidence_set(
                            evidence, 0,
                            "DIRECT exposes multiple anonymous RX mappings");
                    exposed = 1;
                }
            }
        }
        if (!exposed)
            return evidence_set(evidence, 0,
                                "selected walks do not expose the payload");
        if (!payload.present) {
            evidence->payload_rx_base = inferred_payload->start;
            evidence->payload_rx_size =
                (size_t)(inferred_payload->end - inferred_payload->start);
        }
    }
    return evidence_set(evidence, 1,
                        "DIRECT exposes the payload in a selected walk");
}

int verifier_technique_validate_selected(
    const process_maps_t *mappings, const verifier_trace_set_t *traces,
    const verifier_technique_expectation_t *expectation,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    verifier_technique_evidence_t *evidence) {
    selected_traces_t selected;
    checked_interval_t payload;
    checked_interval_t native;
    checked_interval_t workspace;
    const process_mapping_t *native_mapping;

    if (evidence == NULL) {
        errno = EINVAL;
        return 0;
    }
    memset(evidence, 0, sizeof(*evidence));
    if (mappings == NULL || expectation == NULL || read_memory == NULL ||
        (mappings->count != 0 && mappings->entries == NULL) ||
        (expectation->technique != SPOOF_TECHNIQUE_DESYNC &&
         expectation->technique != SPOOF_TECHNIQUE_SYNTHETIC) ||
        !selected_traces_open(traces, &selected) ||
        !checked_interval_open(expectation->payload_rx_base,
                               expectation->payload_rx_size, &payload) ||
        !checked_interval_open(expectation->native_stack_base,
                               expectation->native_stack_size, &native) ||
        !checked_interval_open(expectation->synthetic_workspace_base,
                               expectation->synthetic_workspace_size,
                               &workspace) ||
        !payload.present || !native.present) {
        errno = EINVAL;
        return evidence_set(evidence, 0,
                            "invalid second-call evidence input");
    }

    native_mapping = mapping_for_interval(mappings, &native, 1);
    if (!mapping_is_rw_nonexec(native_mapping))
        return evidence_set(evidence, 0,
                            "captured native-stack mapping changed");
    evidence->native_stack_base = native.start;
    evidence->native_stack_size =
        (size_t)(native.end - native.start);

    if (!payload_interval_is_rx(mappings, &payload))
        return evidence_set(evidence, 0,
                            "expected payload interval is not anonymous RX");
    if (payload.present) {
        evidence->payload_rx_base = payload.start;
        evidence->payload_rx_size =
            (size_t)(payload.end - payload.start);
    }
    if (!traces_are_complete_and_file_backed(mappings, &selected, &payload,
                                             evidence))
        return 0;

    if (expectation->technique == SPOOF_TECHNIQUE_DESYNC) {
        if (expectation->synthetic_plan != NULL || workspace.present)
            return evidence_set(evidence, 0,
                                "Desync received Synthetic expectations");
        return validate_desync(mappings, &selected, &native, read_memory,
                               read_context, evidence);
    }

    if (expectation->synthetic_plan != NULL)
        return validate_synthetic_plan(
            mappings, &selected, expectation, &native, &workspace,
            read_memory, read_context, evidence);
    return validate_synthetic_inferred(
        mappings, &selected, &native, &workspace, read_memory, read_context,
        evidence);
}
