#pragma once

/**
 * @file
 * @brief   sframe v3 stack walker used by the verifier
 * @ingroup backstitch_verifier
 */

#include "process/maps.h"
#include "verify/trace.h"

#include <stdint.h>

struct user_regs_struct;

/** @addtogroup backstitch_verifier
 * @{
 */

/** @brief   read a live task word, not a memory snapshot
 *
 * a ptrace reader must keep the task stopped and set errno on failure.
 */
typedef int verifier_sframe_read_u64_fn(void *context, uintptr_t address,
                                        uint64_t *value);

/** @brief   recover a trace using sframe metadata from mapped files
 *
 * inputs must describe the same stopped task. initialize `trace` to zero;
 * completion or failure is recorded there. other threads may race memory.
 * file and decoder state are released before return.
 */
void verifier_sframe_walk(
    const process_maps_t *mappings,
    const struct user_regs_struct *registers,
    verifier_sframe_read_u64_fn *read_u64, void *read_context,
    verifier_trace_t *trace);

/** @} */
