#pragma once

/**
 * @file
 * @brief   ptrace transport for an existing process
 * @ingroup backstitch_remote
 *
 * the run returns 1 on success or 0 with errno set. optional diagnostics may
 * be empty or truncated. only the process-leader thread is controlled; other
 * target threads remain live.
 */

#include "payload/spoof.h"
#include "synthetic/plan.h"
#include "unwind/spoof_unwind.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/** @addtogroup backstitch_remote
 * @{
 */

/** @brief   remote run results
 *
 * on success, all fields are valid and temporary mapping addresses refer to
 * memory already unmapped. after a valid call fails, only `context_restored`
 * is meaningful.
 *
 * that flag covers registers, xstate, signal mask and debug registers; it
 * does not establish stack restoration, unmapping or detach.
 */
typedef struct remote_inject_result {
    uintptr_t payload_address;
    size_t payload_size;
    size_t code_size;
    uintptr_t call_return;
    uintptr_t tail_rbp;
    uintptr_t synthetic_workspace;
    size_t synthetic_workspace_size;
    synthetic_plan_t synthetic_plan;
    uintptr_t payload_return;
    spoof_config_t config;
    int context_restored;
} remote_inject_result_t;

/** @brief   payload call observed at a remote syscall-entry stop */
typedef enum remote_sample_phase {
    REMOTE_SAMPLE_PHASE_DIRECT = 1,
    REMOTE_SAMPLE_PHASE_DESYNC = 2,
    REMOTE_SAMPLE_PHASE_SYNTHETIC = 3,
} remote_sample_phase_t;

/** @brief   immutable target state borrowed for the sample callback only
 *
 * addresses belong to the target; the payload interval covers the full rx
 * mapping. synthetic workspace and plan fields are zero/NULL for desync. for
 * synthetic they describe the selected run, including its direct sample.
 */
typedef struct remote_sample_view {
    pid_t tid;
    remote_sample_phase_t phase;
    spoof_technique_t technique;
    uintptr_t payload_rx_base;
    size_t payload_rx_size;
    uintptr_t synthetic_workspace_base;
    size_t synthetic_workspace_size;
    const synthetic_plan_t *synthetic_plan;
} remote_sample_view_t;

/** @brief   inspect a stopped clock_nanosleep entry without changing ptrace
 * state.
 *
 * do not resume, wait for or detach the task.
 *
 * @return  nonzero to continue, zero to abort. an unset errno becomes
 * ECANCELED.
 */
typedef int (*remote_sample_fn)(const remote_sample_view_t *sample,
                                void *context);

/** @brief   borrowed arguments for a remote payload run */
typedef struct remote_inject_request {
    pid_t leader_tid;
    const char *image_path;
    spoof_technique_t technique;
    spoof_unwind_format_t unwind_format;
    remote_sample_fn sample;
    void *sample_context;
} remote_inject_request_t;

/** @brief   run the flat payload in an existing amd64 process
 *
 * the tid must name the process leader, excluding the controller. the image
 * must be a nonempty regular flat file no larger than 1 mib. require seccomp,
 * cet shadow stacks, ibt and syscall user dispatch to be disabled. resolve
 * sites from target libc using exactly the selected metadata format.
 *
 * success includes execution, restoration, unmapping and detach. with
 * sampling, success also requires one direct and one selected callback, in
 * that order. callback failure may stop after either sample. invalid
 * arguments leave `result` unchanged. other failures follow the
 * `remote_inject_result_t` contract.
 */
int remote_inject_spoof(const remote_inject_request_t *request,
                        remote_inject_result_t *result, char *error,
                        size_t error_size);

/** @} */
