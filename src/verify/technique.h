#pragma once

/**
 * @file
 * @brief   semantic checks for recovered stack traces
 * @ingroup backstitch_verifier
 *
 * validators return 1 on success or 0 with a reason in `evidence` on failure.
 */

#include "core/technique.h"
#include "process/maps.h"
#include "synthetic/plan.h"
#include "verify/trace.h"

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_verifier
 * @{
 */

#define VERIFIER_TECHNIQUE_REASON_SIZE 192U
#define VERIFIER_DESYNC_MIN_RECORD_COUNT 2U

/** @brief   expected ranges and borrowed plan for a two-call observation
 *
 * a range is absent only when both base and size are zero. direct local
 * samples may infer the payload range; selected samples require that range
 * and the native stack captured during direct sampling. a plan selects exact
 * synthetic validation; otherwise infer the local chain from trace
 * transitions.
 */
typedef struct verifier_technique_expectation {
    spoof_technique_t technique;
    uintptr_t payload_rx_base;
    size_t payload_rx_size;
    uintptr_t native_stack_base;
    size_t native_stack_size;
    uintptr_t synthetic_workspace_base;
    size_t synthetic_workspace_size;
    const synthetic_plan_t *synthetic_plan;
} verifier_technique_expectation_t;

/** @brief   semantic result and ranges learned from direct sampling
 *
 * validators initialize the object. failure may still publish ranges; use
 * them only when `passed` is nonzero.
 */
typedef struct verifier_technique_evidence {
    int passed;
    uintptr_t payload_rx_base;
    size_t payload_rx_size;
    uintptr_t native_stack_base;
    size_t native_stack_size;
    char reason[VERIFIER_TECHNIQUE_REASON_SIZE];
} verifier_technique_evidence_t;

/** @brief   read a small range from the stopped task
 *
 * validators check it against `maps` before reading and discard the buffer on
 * failure.
 */
typedef int (*verifier_technique_memory_reader_fn)(void *context,
                                                   uintptr_t address,
                                                   void *buffer,
                                                   size_t size);

/** @brief   validate payload exposure and capture the native stack mapping
 *
 * at least one walker must expose the payload. innermost sps must share one
 * rw, non-executable mapping. without a supplied payload range, exposed
 * anonymous pcs must identify one vma. return the ranges in `evidence`.
 */
int verifier_technique_validate_direct(
    const process_maps_t *mappings, const verifier_trace_set_t *traces,
    const verifier_technique_expectation_t *expectation,
    verifier_technique_evidence_t *evidence);

/** @brief   validate the selected desync or synthetic trace
 *
 * require complete walks with file-backed executable pcs, no payload pc, and
 * the native-stack interval captured during direct sampling.
 *
 * desync must converge on linked native records ending in a zero rbp.
 * synthetic must match planned or inferred records and their bytes; recovered
 * stack state must avoid the captured native stack.
 */
int verifier_technique_validate_selected(
    const process_maps_t *mappings, const verifier_trace_set_t *traces,
    const verifier_technique_expectation_t *expectation,
    verifier_technique_memory_reader_fn read_memory, void *read_context,
    verifier_technique_evidence_t *evidence);

/** @} */
