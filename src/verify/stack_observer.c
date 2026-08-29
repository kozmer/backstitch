#include "verify/stack_observer.h"

#include "process/maps.h"
#include "verify/sframe_walk.h"
#include "verify/technique.h"
#include "verify/trace.h"

#include <errno.h>
#include <inttypes.h>
#include <libunwind-ptrace.h>
#include <libunwind.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>

typedef struct observer {
    pid_t tid;
    struct user_regs_struct registers;
    process_maps_t mappings;
    unw_addr_space_t address_space;
    void *unwind_context;
} observer_t;

static int read_remote_u64(const observer_t *observer, uint64_t address,
                           uint64_t *value) {
    long word;

    if ((address & (sizeof(uint64_t) - 1)) != 0 ||
        !process_maps_range_is_readable(&observer->mappings, address,
                                        sizeof(*value))) {
        errno = EFAULT;
        return 0;
    }

    errno = 0;
    word = ptrace(PTRACE_PEEKDATA, observer->tid, (void *)(uintptr_t)address,
                  NULL);
    if (word == -1 && errno != 0)
        return 0;

    _Static_assert(sizeof(word) == sizeof(*value),
                   "AMD64 ptrace word must be 64 bits");
    memcpy(value, &word, sizeof(*value));
    return 1;
}

static int read_remote_u64_callback(void *context, uintptr_t address,
                                    uint64_t *value) {
    return read_remote_u64(context, address, value);
}

static int read_remote_memory(void *context, uintptr_t address,
                              void *buffer, size_t size) {
    observer_t *observer = context;
    unsigned char *output = buffer;

    if (observer == NULL || buffer == NULL || size == 0 ||
        size > sizeof(synthetic_frame_record_t) ||
        (address & (sizeof(uint64_t) - 1U)) != 0 ||
        (size & (sizeof(uint64_t) - 1U)) != 0 ||
        !process_maps_range_is_readable(&observer->mappings, address,
                                        size)) {
        errno = EINVAL;
        return 0;
    }

    for (size_t offset = 0; offset < size; offset += sizeof(uint64_t)) {
        uint64_t value;

        if (!read_remote_u64(observer, address + offset, &value))
            return 0;
        memcpy(output + offset, &value, sizeof(value));
    }
    return 1;
}

static void set_observer_failure(
    verifier_technique_evidence_t *evidence, const char *reason) {
    memset(evidence, 0, sizeof(*evidence));
    snprintf(evidence->reason, sizeof(evidence->reason), "%s", reason);
}

static void walk_frame_pointers(const observer_t *observer,
                                verifier_trace_t *trace) {
    uint64_t ip = observer->registers.rip;
    uint64_t sp = observer->registers.rsp;
    uint64_t bp = observer->registers.rbp;

    trace->name = "frame-pointer";
    for (;;) {
        uint64_t cfa = 0;
        uint64_t next_bp;
        uint64_t return_ip;
        uint64_t lookup_ip = trace->count == 0 || ip == 0 ? ip : ip - 1;

        if (verifier_trace_has_state(trace, ip, sp, bp)) {
            verifier_trace_set_reason(
                trace, 0, "cycle at ip=%#" PRIx64 " bp=%#" PRIx64, ip,
                bp);
            return;
        }
        if (bp != 0 && bp <= UINT64_MAX - 16)
            cfa = bp + 16;
        if (!verifier_trace_append(trace, ip, lookup_ip, sp, bp, cfa))
            return;
        if (ip == 0 || bp == 0) {
            verifier_trace_set_reason(trace, 1, "zero terminal register");
            return;
        }
        if ((bp & 7) != 0) {
            verifier_trace_set_reason(trace, 0, "unaligned RBP %#" PRIx64,
                                      bp);
            return;
        }
        if (bp > UINT64_MAX - 8 ||
            !read_remote_u64(observer, bp, &next_bp) ||
            !read_remote_u64(observer, bp + 8, &return_ip)) {
            verifier_trace_set_reason(
                trace, 0, "cannot read frame record at %#" PRIx64 ": %s", bp,
                strerror(errno));
            return;
        }
        if (return_ip == 0) {
            verifier_trace_set_reason(
                trace, 0, "frame record contains an unexpected zero RA");
            return;
        }

        ip = return_ip;
        sp = bp + 16;
        bp = next_bp;
    }
}

static void walk_dwarf(observer_t *observer, verifier_trace_t *trace) {
    unw_cursor_t cursor;
    int initialized;

    trace->name = "dwarf/libunwind";
    initialized = unw_init_remote(&cursor, observer->address_space,
                                  observer->unwind_context);
    if (initialized < 0) {
        verifier_trace_set_reason(trace, 0, "unw_init_remote failed: %s",
                                  unw_strerror(initialized));
        return;
    }

    for (;;) {
        unw_word_t ip = 0;
        unw_word_t sp = 0;
        unw_word_t bp = 0;
        unw_word_t caller_sp = 0;
        uint64_t lookup_ip;
        int step;

        if (unw_get_reg(&cursor, UNW_REG_IP, &ip) < 0 ||
            unw_get_reg(&cursor, UNW_REG_SP, &sp) < 0 ||
            unw_get_reg(&cursor, UNW_TDEP_BP, &bp) < 0) {
            verifier_trace_set_reason(
                trace, 0, "cannot read libunwind cursor registers");
            return;
        }
        lookup_ip = trace->count == 0 || ip == 0 ? ip : ip - 1;
        if (!verifier_trace_append(trace, ip, lookup_ip, sp, bp, 0))
            return;

        step = unw_step(&cursor);
        if (step == 0) {
            verifier_trace_set_reason(
                trace, 1, "libunwind reached the outermost frame");
            return;
        }
        if (step < 0) {
            verifier_trace_set_reason(trace, 0, "libunwind step failed: %s",
                                      unw_strerror(step));
            return;
        }
        if (unw_get_reg(&cursor, UNW_REG_SP, &caller_sp) < 0) {
            verifier_trace_set_reason(
                trace, 0, "cannot read caller SP from libunwind cursor");
            return;
        }
        trace->frames[trace->count - 1].cfa = caller_sp;
    }
}

static int symbolize_ip(void *context, uintptr_t ip, char *name,
                        size_t name_size, uintptr_t *offset) {
    observer_t *observer = context;
    unw_word_t unwind_offset = 0;

    if (observer->address_space == NULL || observer->unwind_context == NULL ||
        unw_get_proc_name_by_ip(observer->address_space, ip, name, name_size,
                                &unwind_offset,
                                observer->unwind_context) != 0)
        return 0;

    *offset = unwind_offset;
    return 1;
}

static void destroy_observer(observer_t *observer) {
    process_maps_destroy(&observer->mappings);
    if (observer->unwind_context != NULL)
        _UPT_destroy(observer->unwind_context);
    if (observer->address_space != NULL)
        unw_destroy_addr_space(observer->address_space);
    memset(observer, 0, sizeof(*observer));
}

stack_observer_result_t stack_observer_observe_stopped(
    pid_t tid, const struct user_regs_struct *registers, int verbose,
    const char *phase, stack_observer_profile_t profile,
    stack_observer_sample_kind_t sample_kind,
    const verifier_technique_expectation_t *expectation,
    verifier_technique_evidence_t *evidence) {
    observer_t observer = {.tid = tid};
    verifier_trace_t frame_pointer = {0};
    verifier_trace_t dwarf = {0};
    verifier_trace_t sframe = {0};
    verifier_trace_set_t traces = {
        .frame_pointer = &frame_pointer,
        .dwarf = &dwarf,
    };
    verifier_trace_analysis_t analysis;
    verifier_trace_report_context_t report_context = {
        .tid = tid,
        .mappings = &observer.mappings,
        .symbolize = symbolize_ip,
        .symbolizer_context = &observer,
    };
    stack_observer_result_t result =
        STACK_OBSERVER_RESULT_INCONCLUSIVE;

    if (evidence == NULL) {
        errno = EINVAL;
        return STACK_OBSERVER_RESULT_INCONCLUSIVE;
    }
    set_observer_failure(evidence, "observer did not produce evidence");
    if (tid <= 1 || registers == NULL || phase == NULL || *phase == '\0' ||
        expectation == NULL ||
        (profile != STACK_OBSERVER_PROFILE_FP_DWARF &&
         profile != STACK_OBSERVER_PROFILE_FP_DWARF_SFRAME) ||
        (sample_kind != STACK_OBSERVER_SAMPLE_DIRECT &&
         sample_kind != STACK_OBSERVER_SAMPLE_SELECTED)) {
        errno = EINVAL;
        set_observer_failure(evidence, "invalid observer input");
        return STACK_OBSERVER_RESULT_INCONCLUSIVE;
    }

    observer.registers = *registers;
    if (!process_maps_read(tid, &observer.mappings)) {
        perror("read process mappings");
        set_observer_failure(evidence, "cannot read process mappings");
        goto cleanup;
    }
    if (verbose)
        verifier_trace_report_anonymous_mappings(&observer.mappings);

    observer.address_space = unw_create_addr_space(&_UPT_accessors, 0);
    observer.unwind_context = _UPT_create(tid);
    if (observer.address_space == NULL || observer.unwind_context == NULL) {
        fprintf(stderr, "failed to initialize remote libunwind context\n");
        set_observer_failure(evidence,
                             "cannot initialize remote libunwind");
        goto cleanup;
    }

    walk_frame_pointers(&observer, &frame_pointer);
    walk_dwarf(&observer, &dwarf);
    if (profile == STACK_OBSERVER_PROFILE_FP_DWARF_SFRAME) {
        verifier_sframe_walk(&observer.mappings, &observer.registers,
                             read_remote_u64_callback, &observer, &sframe);
        traces.sframe = &sframe;
    }

    if (verbose)
        verifier_trace_report_verbose(&report_context, &traces);
    verifier_trace_analyze(&observer.mappings, &traces, &analysis);
    verifier_trace_report_summary(&report_context, phase, &traces,
                                  &analysis);
    if (sample_kind == STACK_OBSERVER_SAMPLE_DIRECT) {
        (void)verifier_technique_validate_direct(
            &observer.mappings, &traces, expectation, evidence);
    } else {
        (void)verifier_technique_validate_selected(
            &observer.mappings, &traces, expectation, read_remote_memory,
            &observer, evidence);
    }
    printf("%s checks: %s (%s)\n", phase,
           evidence->passed ? "passed" : "failed", evidence->reason);
    result = analysis.result;

cleanup:
    destroy_observer(&observer);
    return result;
}
