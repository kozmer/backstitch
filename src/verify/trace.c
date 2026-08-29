#include "verify/trace.h"

#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef struct trace_match {
    size_t left_index;
    size_t right_index;
    size_t length;
} trace_match_t;

static int mapping_is_anonymous_executable(
    const process_mapping_t *mapping) {
    return mapping != NULL && mapping->path[0] == '\0' &&
           process_mapping_is_executable(mapping);
}

static size_t anonymous_executable_mapping_count(
    const process_maps_t *mappings) {
    size_t count = 0;

    for (size_t i = 0; i < mappings->count; i++) {
        const process_mapping_t *mapping = &mappings->entries[i];

        if (mapping_is_anonymous_executable(mapping))
            count++;
    }
    return count;
}

static const char *short_name(const char *path) {
    const char *slash = strrchr(path, '/');

    return slash == NULL ? path : slash + 1;
}

static void mapping_description(const process_maps_t *mappings,
                                uintptr_t ip, char *buffer, size_t size) {
    const process_mapping_t *mapping = process_maps_find(mappings, ip);

    if (mapping == NULL) {
        snprintf(buffer, size, "[unknown]");
        return;
    }
    if (mapping->path[0] == '\0') {
        snprintf(buffer, size, "[anonymous]+0x%" PRIxPTR,
                 ip - mapping->start);
        return;
    }

    snprintf(buffer, size, "%s+0x%" PRIx64, short_name(mapping->path),
             mapping->file_offset + ip - mapping->start);
}

static int same_frame_state(const verifier_trace_frame_t *left,
                            const verifier_trace_frame_t *right) {
    return left->ip == right->ip && left->sp == right->sp &&
           left->bp == right->bp && left->cfa == right->cfa;
}

static size_t common_suffix_length(const verifier_trace_t *left,
                                   const verifier_trace_t *right) {
    size_t length = 0;

    while (length < left->count && length < right->count &&
           same_frame_state(&left->frames[left->count - 1 - length],
                            &right->frames[right->count - 1 - length]))
        length++;
    return length;
}

static trace_match_t longest_common_run(const verifier_trace_t *left,
                                        const verifier_trace_t *right) {
    trace_match_t best = {0};

    for (size_t left_index = 0; left_index < left->count; left_index++) {
        for (size_t right_index = 0; right_index < right->count;
             right_index++) {
            size_t length = 0;

            while (left_index + length < left->count &&
                   right_index + length < right->count &&
                   same_frame_state(&left->frames[left_index + length],
                                    &right->frames[right_index + length]))
                length++;
            if (length > best.length) {
                best.left_index = left_index;
                best.right_index = right_index;
                best.length = length;
            }
        }
    }
    return best;
}

static size_t common_three_way_suffix(const verifier_trace_t *first,
                                      const verifier_trace_t *second,
                                      const verifier_trace_t *third) {
    size_t length = 0;

    while (length < first->count && length < second->count &&
           length < third->count &&
           same_frame_state(&first->frames[first->count - 1 - length],
                            &second->frames[second->count - 1 - length]) &&
           same_frame_state(&first->frames[first->count - 1 - length],
                            &third->frames[third->count - 1 - length]))
        length++;
    return length;
}

static size_t non_file_backed_frames(const process_maps_t *mappings,
                                     const verifier_trace_t *trace) {
    size_t count = 0;

    for (size_t i = 0; i < trace->count; i++) {
        const process_mapping_t *mapping =
            process_maps_find(mappings, trace->frames[i].ip);

        if (!process_mapping_is_file_backed_executable(mapping))
            count++;
    }
    return count;
}

static size_t anonymous_executable_frames(const process_maps_t *mappings,
                                          const verifier_trace_t *trace) {
    size_t count = 0;

    for (size_t i = 0; i < trace->count; i++) {
        const process_mapping_t *mapping =
            process_maps_find(mappings, trace->frames[i].ip);

        if (mapping_is_anonymous_executable(mapping))
            count++;
    }
    return count;
}

static verifier_trace_metrics_t trace_metrics(
    const process_maps_t *mappings, const verifier_trace_t *trace) {
    return (verifier_trace_metrics_t){
        .non_file_backed_frames = non_file_backed_frames(mappings, trace),
        .anonymous_executable_frames =
            anonymous_executable_frames(mappings, trace),
    };
}

static void print_trace(const verifier_trace_report_context_t *context,
                        const verifier_trace_t *trace) {
    printf("\n-- %s pid %ld --\n", trace->name, (long)context->tid);
    for (size_t i = 0; i < trace->count; i++) {
        const verifier_trace_frame_t *frame = &trace->frames[i];
        char mapping[PATH_MAX + 64];
        char symbol[256];
        uintptr_t offset = 0;
        int named = 0;

        mapping_description(context->mappings, frame->ip, mapping,
                            sizeof(mapping));
        if (context->symbolize != NULL && frame->ip != 0 &&
            context->symbolize(context->symbolizer_context, frame->ip,
                               symbol, sizeof(symbol), &offset))
            named = 1;

        printf("#%02zu  ip=%#018" PRIxPTR " lookup=%#018" PRIxPTR
               " sp=%#018" PRIxPTR " bp=%#018" PRIxPTR
               " cfa=%#018" PRIxPTR "  ",
               i, frame->ip, frame->lookup_ip, frame->sp, frame->bp,
               frame->cfa);
        if (named)
            printf("%s+0x%lx (%s)\n", symbol, (unsigned long)offset,
                   mapping);
        else
            printf("%s\n", mapping);
    }
    printf("status: %s (%s)\n", trace->complete ? "complete" : "failed",
           trace->reason[0] == '\0' ? "no reason recorded" : trace->reason);
}

static void print_sample_location(
    const verifier_trace_report_context_t *context,
    const verifier_trace_t *trace) {
    const verifier_trace_frame_t *frame;
    char mapping[PATH_MAX + 64];
    char symbol[256];
    uintptr_t offset = 0;

    if (trace->count == 0) {
        puts("sampled at: unavailable");
        return;
    }

    frame = &trace->frames[0];
    mapping_description(context->mappings, frame->ip, mapping,
                        sizeof(mapping));
    printf("sampled at: ");
    if (context->symbolize != NULL && frame->ip != 0 &&
        context->symbolize(context->symbolizer_context, frame->ip, symbol,
                           sizeof(symbol), &offset))
        printf("%s+0x%lx (%s)\n", symbol, (unsigned long)offset, mapping);
    else
        puts(mapping);
}

static void compare_traces(const verifier_trace_t *left,
                           const verifier_trace_t *right) {
    size_t common = common_suffix_length(left, right);
    trace_match_t run = longest_common_run(left, right);
    int exact = left->count == right->count && common == left->count;

    printf("%-18s vs %-18s exact=%s common-suffix=%zu longest-run=%zu@%zu/%zu",
           left->name, right->name, exact ? "yes" : "no", common,
           run.length, run.left_index, run.right_index);
    if (!exact) {
        size_t left_prefix = left->count - common;
        size_t right_prefix = right->count - common;

        printf(" differing-prefix=%zu/%zu", left_prefix, right_prefix);
    }
    putchar('\n');
}

void verifier_trace_set_reason(verifier_trace_t *trace, int complete,
                               const char *format, ...) {
    va_list arguments;

    trace->complete = complete;
    va_start(arguments, format);
    vsnprintf(trace->reason, sizeof(trace->reason), format, arguments);
    va_end(arguments);
}

int verifier_trace_append(verifier_trace_t *trace, uintptr_t ip,
                          uintptr_t lookup_ip, uintptr_t sp, uintptr_t bp,
                          uintptr_t cfa) {
    if (trace->count == VERIFIER_TRACE_MAX_FRAMES) {
        verifier_trace_set_reason(trace, 0, "frame limit (%u) reached",
                                  VERIFIER_TRACE_MAX_FRAMES);
        return 0;
    }

    trace->frames[trace->count++] = (verifier_trace_frame_t){
        .ip = ip,
        .lookup_ip = lookup_ip,
        .sp = sp,
        .bp = bp,
        .cfa = cfa,
    };
    return 1;
}

int verifier_trace_has_state(const verifier_trace_t *trace, uintptr_t ip,
                             uintptr_t sp, uintptr_t bp) {
    for (size_t i = 0; i < trace->count; i++) {
        const verifier_trace_frame_t *frame = &trace->frames[i];

        if (frame->ip == ip && frame->sp == sp && frame->bp == bp)
            return 1;
    }
    return 0;
}

void verifier_trace_analyze(const process_maps_t *mappings,
                            const verifier_trace_set_t *traces,
                            verifier_trace_analysis_t *analysis) {
    int exposed;
    int file_backed_only;

    memset(analysis, 0, sizeof(*analysis));
    analysis->anonymous_executable_mappings =
        anonymous_executable_mapping_count(mappings);
    analysis->frame_pointer = trace_metrics(mappings, traces->frame_pointer);
    analysis->dwarf = trace_metrics(mappings, traces->dwarf);
    if (traces->sframe != NULL)
        analysis->sframe = trace_metrics(mappings, traces->sframe);

    analysis->fp_dwarf_suffix =
        common_suffix_length(traces->frame_pointer, traces->dwarf);
    if (traces->sframe != NULL) {
        analysis->three_way_suffix = common_three_way_suffix(
            traces->frame_pointer, traces->dwarf, traces->sframe);
    }

    exposed = analysis->frame_pointer.anonymous_executable_frames != 0 ||
              analysis->dwarf.anonymous_executable_frames != 0 ||
              analysis->sframe.anonymous_executable_frames != 0;
    file_backed_only =
        analysis->anonymous_executable_mappings != 0 &&
        traces->frame_pointer->complete && traces->dwarf->complete &&
        analysis->frame_pointer.non_file_backed_frames == 0 &&
        analysis->dwarf.non_file_backed_frames == 0 &&
        ((traces->sframe != NULL && traces->sframe->complete &&
          analysis->three_way_suffix != 0 &&
          analysis->sframe.non_file_backed_frames == 0) ||
         (traces->sframe == NULL && analysis->fp_dwarf_suffix != 0));

    if (exposed)
        analysis->result = STACK_OBSERVER_RESULT_EXPOSED;
    else if (file_backed_only)
        analysis->result = STACK_OBSERVER_RESULT_FILE_BACKED_ONLY;
    else
        analysis->result = STACK_OBSERVER_RESULT_INCONCLUSIVE;
}

void verifier_trace_report_anonymous_mappings(
    const process_maps_t *mappings) {
    printf("\n-- anonymous executable mappings --\n");
    for (size_t i = 0; i < mappings->count; i++) {
        const process_mapping_t *mapping = &mappings->entries[i];

        if (!mapping_is_anonymous_executable(mapping))
            continue;
        printf("%#" PRIxPTR "-%#" PRIxPTR " %s (%" PRIuPTR " bytes)\n",
               mapping->start, mapping->end, mapping->permissions,
               mapping->end - mapping->start);
    }
    if (anonymous_executable_mapping_count(mappings) == 0)
        puts("(none)");
}

void verifier_trace_report_verbose(
    const verifier_trace_report_context_t *context,
    const verifier_trace_set_t *traces) {
    print_trace(context, traces->frame_pointer);
    print_trace(context, traces->dwarf);
    if (traces->sframe != NULL)
        print_trace(context, traces->sframe);
    printf("\n-- same-snapshot comparison --\n");
    compare_traces(traces->frame_pointer, traces->dwarf);
    if (traces->sframe != NULL) {
        compare_traces(traces->frame_pointer, traces->sframe);
        compare_traces(traces->dwarf, traces->sframe);
    }
}

void verifier_trace_report_summary(
    const verifier_trace_report_context_t *context, const char *phase,
    const verifier_trace_set_t *traces,
    const verifier_trace_analysis_t *analysis) {
    printf("\n%s stack (tid=%ld)\n", phase,
           (long)context->tid);
    print_sample_location(context, traces->frame_pointer);
    printf("anonymous executable mapping: %s (%zu)\n",
           analysis->anonymous_executable_mappings == 0 ? "absent"
                                                        : "present",
           analysis->anonymous_executable_mappings);
    puts("walker             status      frames  non-file-backed");
    printf("%-18s %-10s %6zu %13zu\n", traces->frame_pointer->name,
           traces->frame_pointer->complete ? "complete" : "stopped",
           traces->frame_pointer->count,
           analysis->frame_pointer.non_file_backed_frames);
    printf("%-18s %-10s %6zu %13zu\n", traces->dwarf->name,
           traces->dwarf->complete ? "complete" : "stopped",
           traces->dwarf->count, analysis->dwarf.non_file_backed_frames);
    if (traces->sframe != NULL) {
        printf("%-18s %-10s %6zu %13zu\n", traces->sframe->name,
               traces->sframe->complete ? "complete" : "stopped",
               traces->sframe->count,
               analysis->sframe.non_file_backed_frames);
        printf("common three-way suffix: %zu frames\n",
               analysis->three_way_suffix);
    } else {
        printf("%-18s %-10s %6s %13s\n", "sframe-v3", "skipped", "-", "-");
        puts("sframe: not selected (--dwarf mode)");
        printf("common fp/dwarf suffix: %zu frames\n",
               analysis->fp_dwarf_suffix);
    }

    switch (analysis->result) {
    case STACK_OBSERVER_RESULT_EXPOSED:
        printf("%s: anonymous executable frame observed\n",
               phase);
        break;
    case STACK_OBSERVER_RESULT_FILE_BACKED_ONLY:
        printf("%s: all recovered frames are file-backed\n",
               phase);
        break;
    case STACK_OBSERVER_RESULT_INCONCLUSIVE:
        if (analysis->anonymous_executable_mappings == 0) {
            printf("%s: could not classify the stack: "
                   "no anonymous executable mapping found\n",
                   phase);
        } else {
            printf("%s: could not classify the recovered stack\n",
                   phase);
        }
        break;
    }
}

const char *stack_observer_result_name(stack_observer_result_t result) {
    switch (result) {
    case STACK_OBSERVER_RESULT_EXPOSED:
        return "anonymous frame";
    case STACK_OBSERVER_RESULT_FILE_BACKED_ONLY:
        return "file-backed frames";
    case STACK_OBSERVER_RESULT_INCONCLUSIVE:
        return "undetermined";
    }
    return "undetermined";
}
