#pragma once

/**
 * @file
 * @brief   stack walking and provenance checks for the verifier
 * @ingroup backstitch_verifier
 *
 * every profile runs frame-pointer and dwarf walkers; the sframe profile adds
 * a sframe v3 walker. classification considers every anonymous executable
 * mapping, not just the expected payload.
 */

#include "verify/technique.h"
#include "verify/trace.h"

#include <sys/types.h>

struct user_regs_struct;

/** @addtogroup backstitch_verifier
 * @{
 */

typedef enum stack_observer_profile {
    STACK_OBSERVER_PROFILE_UNSET,
    STACK_OBSERVER_PROFILE_FP_DWARF,
    STACK_OBSERVER_PROFILE_FP_DWARF_SFRAME,
} stack_observer_profile_t;

typedef enum stack_observer_sample_kind {
    STACK_OBSERVER_SAMPLE_DIRECT,
    STACK_OBSERVER_SAMPLE_SELECTED,
} stack_observer_sample_kind_t;

/** @brief   walk and classify a thread owned through ptrace
 *
 * keep `tid` stopped and allow no competing ptrace operations. other threads
 * may still change mappings or memory.
 *
 * return a classification, not a success flag. setup failure is inconclusive;
 * a partial walk may prove exposure. errno is not authoritative. valid
 * `evidence` storage is always initialized.
 */
stack_observer_result_t stack_observer_observe_stopped(
    pid_t tid, const struct user_regs_struct *registers, int verbose,
    const char *phase, stack_observer_profile_t profile,
    stack_observer_sample_kind_t sample_kind,
    const verifier_technique_expectation_t *expectation,
    verifier_technique_evidence_t *evidence);

/** @} */
