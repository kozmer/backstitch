#pragma once

/**
 * @file
 * @brief   trace storage and reporting for the verifier
 * @ingroup backstitch_verifier
 */

#include "process/maps.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/** @addtogroup backstitch_verifier
 * @{
 */

#define VERIFIER_TRACE_MAX_FRAMES 128U
#define VERIFIER_TRACE_REASON_SIZE 256U

typedef enum stack_observer_result {
    STACK_OBSERVER_RESULT_INCONCLUSIVE,
    STACK_OBSERVER_RESULT_EXPOSED,
    STACK_OBSERVER_RESULT_FILE_BACKED_ONLY,
} stack_observer_result_t;

typedef struct verifier_trace_frame {
    uintptr_t ip;
    /** @brief   unwind lookup address, normally the caller pc minus one */
    uintptr_t lookup_ip;
    uintptr_t sp;
    uintptr_t bp;
    /** @brief   canonical frame address, or zero when the walker cannot supply it */
    uintptr_t cfa;
} verifier_trace_frame_t;

/** @brief   one walker's result
 *
 * initialize to zero; `name` is borrowed through reporting.
 */
typedef struct verifier_trace {
    const char *name;
    verifier_trace_frame_t frames[VERIFIER_TRACE_MAX_FRAMES];
    size_t count;
    int complete;
    char reason[VERIFIER_TRACE_REASON_SIZE];
} verifier_trace_t;

/** @brief   required frame-pointer and dwarf traces, plus optional sframe
 *
 * a NULL sframe pointer means that walker was not selected.
 */
typedef struct verifier_trace_set {
    const verifier_trace_t *frame_pointer;
    const verifier_trace_t *dwarf;
    const verifier_trace_t *sframe;
} verifier_trace_set_t;

typedef struct verifier_trace_metrics {
    size_t non_file_backed_frames;
    size_t anonymous_executable_frames;
} verifier_trace_metrics_t;

typedef struct verifier_trace_analysis {
    verifier_trace_metrics_t frame_pointer;
    verifier_trace_metrics_t dwarf;
    verifier_trace_metrics_t sframe;
    size_t anonymous_executable_mappings;
    size_t fp_dwarf_suffix;
    size_t three_way_suffix;
    stack_observer_result_t result;
} verifier_trace_analysis_t;

/** @brief   resolve a pc for reporting
 *
 * failure may leave outputs unchanged. reporting ignores callback errno and
 * falls back to mapping provenance.
 *
 * @param   name output nul-terminated within `name_size` on success
 * @param   offset symbol offset set on success
 * @return  nonzero on success, zero on failure
 */
typedef int verifier_trace_symbolizer_fn(void *context, uintptr_t ip,
                                         char *name, size_t name_size,
                                         uintptr_t *offset);

/** @brief   borrowed reporting inputs
 *
 * `symbolize` is optional; other borrowed state must remain valid during
 * reporting.
 */
typedef struct verifier_trace_report_context {
    pid_t tid;
    const process_maps_t *mappings;
    verifier_trace_symbolizer_fn *symbolize;
    void *symbolizer_context;
} verifier_trace_report_context_t;

void verifier_trace_set_reason(verifier_trace_t *trace, int complete,
                               const char *format, ...)
    __attribute__((format(printf, 3, 4)));

/** @brief   append a frame
 *
 * hitting the fixed limit records an incomplete terminal reason.
 *
 * @return  1 if appended, 0 if the fixed limit is reached
 */
int verifier_trace_append(verifier_trace_t *trace, uintptr_t ip,
                          uintptr_t lookup_ip, uintptr_t sp, uintptr_t bp,
                          uintptr_t cfa);

/** @brief   test for a repeated ip/sp/bp tuple, excluding cfa and lookup ip */
int verifier_trace_has_state(const verifier_trace_t *trace, uintptr_t ip,
                             uintptr_t sp, uintptr_t bp);

/** @brief   classify a trace set against its mappings snapshot
 *
 * exposure takes precedence when any trace contains an anonymous executable
 * frame. file-backed-only requires an anonymous executable mapping to exist,
 * complete selected traces, no non-file-backed frame and a common outer
 * suffix. everything else is inconclusive.
 */
void verifier_trace_analyze(const process_maps_t *mappings,
                            const verifier_trace_set_t *traces,
                            verifier_trace_analysis_t *analysis);

void verifier_trace_report_anonymous_mappings(
    const process_maps_t *mappings);

void verifier_trace_report_verbose(
    const verifier_trace_report_context_t *context,
    const verifier_trace_set_t *traces);

void verifier_trace_report_summary(
    const verifier_trace_report_context_t *context, const char *phase,
    const verifier_trace_set_t *traces,
    const verifier_trace_analysis_t *analysis);

/** @brief   return a name in static storage */
const char *stack_observer_result_name(stack_observer_result_t result);

/** @} */
