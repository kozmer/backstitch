#pragma once

/**
 * @file
 * @brief   c/assembly abi for the flat payload
 * @ingroup backstitch_core
 */

/** @addtogroup backstitch_core
 * @{
 */

#include "core/technique.h"

/* offsets consumed by spoof.S. */
#define SPOOF_CONFIG_TARGET_OFFSET 0
#define SPOOF_CONFIG_BRIDGE_OFFSET 8
#define SPOOF_CONFIG_PHASE_OFFSET 16
#define SPOOF_CONFIG_STATUS_OFFSET 20
#define SPOOF_CONFIG_DIRECT_RESULT_OFFSET 24
#define SPOOF_CONFIG_TECHNIQUE_RESULT_OFFSET 32
#define SPOOF_CONFIG_SAVED_RSP_OFFSET 40
#define SPOOF_CONFIG_SAVED_RBP_OFFSET 48
#define SPOOF_CONFIG_SAVED_R12_OFFSET 56
#define SPOOF_CONFIG_TECHNIQUE_OFFSET 64
#define SPOOF_CONFIG_RESERVED0_OFFSET 68
#define SPOOF_CONFIG_SYNTHETIC_RSP_OFFSET 72
#define SPOOF_CONFIG_SYNTHETIC_RBP_OFFSET 80
#define SPOOF_CONFIG_SIZE 88

/* values written by the payload. */
#define SPOOF_PHASE_READY 0
#define SPOOF_PHASE_DIRECT 1
#define SPOOF_PHASE_TECHNIQUE 2
#define SPOOF_PHASE_COMPLETE 3

#define SPOOF_STATUS_DIRECT_RETURNED 1
#define SPOOF_STATUS_TECHNIQUE_RESTORED 2
#define SPOOF_COMPLETE_STATUS \
    (SPOOF_STATUS_DIRECT_RETURNED | SPOOF_STATUS_TECHNIQUE_RESTORED)

#ifndef __ASSEMBLER__

#include <stddef.h>
#include <stdint.h>

/** @brief   payload input and results
 *
 * initialize with `spoof_config_init()` before each run. volatile phase and
 * status fields do not provide inter-thread ordering.
 */
typedef struct spoof_config {
    uintptr_t nanosleep_target;
    uintptr_t bridge_pc;
    volatile uint32_t phase;
    volatile uint32_t status;
    intptr_t direct_result;
    intptr_t technique_result;

    /* private state saved and restored entirely by spoof.S. */
    uintptr_t saved_rsp;
    uintptr_t saved_rbp;
    uintptr_t saved_r12;

    uint32_t technique;
    uint32_t reserved0;
    uintptr_t synthetic_rsp;
    uintptr_t synthetic_rbp;
} spoof_config_t;

static inline void spoof_config_init(spoof_config_t *config,
                                     spoof_technique_t technique,
                                     uintptr_t nanosleep_target,
                                     uintptr_t bridge_pc) {
    *config = (spoof_config_t){
        .nanosleep_target = nanosleep_target,
        .bridge_pc = bridge_pc,
        .technique = (uint32_t)technique,
    };
}

/** @brief   flat-image entry point
 * @param   config configuration that remains writable for the call
 * @return  final `SPOOF_STATUS_*` mask
 */
typedef uintptr_t (*spoof_entry_t)(spoof_config_t *config);

/** @brief   check the returned abi state and results
 *
 * desync requires zero synthetic pointers. synthetic requires rsp congruent
 * to 8 modulo 16 and a 16-byte-aligned rbp. this checks values, not the
 * provenance of a removed workspace.
 */
static inline int spoof_run_completed(const spoof_config_t *config,
                                      uintptr_t result) {
    int desync_inputs;
    int synthetic_inputs;

    if (config == NULL)
        return 0;
    desync_inputs =
        config->technique == (uint32_t)SPOOF_TECHNIQUE_DESYNC &&
        config->synthetic_rsp == 0 && config->synthetic_rbp == 0;
    synthetic_inputs =
        config->technique == (uint32_t)SPOOF_TECHNIQUE_SYNTHETIC &&
        config->synthetic_rsp != 0 && config->synthetic_rbp != 0 &&
        (config->synthetic_rsp & 15U) == 8U &&
        (config->synthetic_rbp & 15U) == 0;

    return config->reserved0 == 0 &&
           (desync_inputs || synthetic_inputs) &&
           result == SPOOF_COMPLETE_STATUS &&
           config->phase == SPOOF_PHASE_COMPLETE &&
           config->status == SPOOF_COMPLETE_STATUS &&
           config->direct_result == 0 && config->technique_result == 0;
}

_Static_assert(offsetof(spoof_config_t, nanosleep_target) ==
                   SPOOF_CONFIG_TARGET_OFFSET,
               "spoof target offset");
_Static_assert(offsetof(spoof_config_t, bridge_pc) ==
                   SPOOF_CONFIG_BRIDGE_OFFSET,
               "spoof bridge offset");
_Static_assert(offsetof(spoof_config_t, phase) ==
                   SPOOF_CONFIG_PHASE_OFFSET,
               "spoof phase offset");
_Static_assert(offsetof(spoof_config_t, status) ==
                   SPOOF_CONFIG_STATUS_OFFSET,
               "spoof status offset");
_Static_assert(offsetof(spoof_config_t, direct_result) ==
                   SPOOF_CONFIG_DIRECT_RESULT_OFFSET,
               "spoof direct result offset");
_Static_assert(offsetof(spoof_config_t, technique_result) ==
                   SPOOF_CONFIG_TECHNIQUE_RESULT_OFFSET,
               "spoof technique-call result offset");
_Static_assert(offsetof(spoof_config_t, saved_rsp) ==
                   SPOOF_CONFIG_SAVED_RSP_OFFSET,
               "spoof saved RSP offset");
_Static_assert(offsetof(spoof_config_t, saved_rbp) ==
                   SPOOF_CONFIG_SAVED_RBP_OFFSET,
               "spoof saved RBP offset");
_Static_assert(offsetof(spoof_config_t, saved_r12) ==
                   SPOOF_CONFIG_SAVED_R12_OFFSET,
               "spoof saved R12 offset");
_Static_assert(offsetof(spoof_config_t, technique) ==
                   SPOOF_CONFIG_TECHNIQUE_OFFSET,
               "spoof technique offset");
_Static_assert(offsetof(spoof_config_t, reserved0) ==
                   SPOOF_CONFIG_RESERVED0_OFFSET,
               "spoof reserved field offset");
_Static_assert(offsetof(spoof_config_t, synthetic_rsp) ==
                   SPOOF_CONFIG_SYNTHETIC_RSP_OFFSET,
               "spoof synthetic RSP offset");
_Static_assert(offsetof(spoof_config_t, synthetic_rbp) ==
                   SPOOF_CONFIG_SYNTHETIC_RBP_OFFSET,
               "spoof synthetic RBP offset");
_Static_assert(sizeof(spoof_config_t) == SPOOF_CONFIG_SIZE,
               "spoof config size");

#endif

/** @} */
