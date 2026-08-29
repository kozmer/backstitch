#pragma once

/**
 * @file
 * @brief   launch and trace a command for the verifier
 * @ingroup backstitch_verifier
 */

#include <sys/types.h>

struct user_regs_struct;

/** @addtogroup backstitch_verifier
 * @{
 */

/** @brief   inspect a stopped clock_nanosleep entry without changing ptrace
 * state.
 *
 * do not resume, wait for or detach the task; other threads remain live.
 *
 * @return  nonzero to continue, zero to abort. an unset errno becomes
 * ECANCELED.
 */
typedef int (*verifier_ptrace_sample_fn)(
    pid_t tid, const struct user_regs_struct *registers, void *context);

/** @brief   launch results
 *
 * `leader_status` is a raw wait status, valid only when
 * `leader_status_available` is nonzero.
 */
typedef struct verifier_ptrace_run_result {
    int sampling_started;
    int leader_status_available;
    int leader_status;
} verifier_ptrace_run_result_t;

/** @brief   launch a command and sample its clock_nanosleep entries
 *
 * after the initial stop, the session owns the child and discovered clones.
 * failure triggers best-effort termination and reaping. success covers
 * tracing and a terminal leader status; sample count, classification and exit
 * status are caller policy.
 *
 * uses process-wide waitpid(-1, ..., __WALL). the process must have no
 * unrelated waitable children or concurrent child-reaping operations.
 *
 * @return  1 on success, 0 with errno set
 */
int verifier_ptrace_run_command(
    char *const command_argv[], verifier_ptrace_sample_fn sample,
    void *sample_context, verifier_ptrace_run_result_t *result);

/** @} */
