#pragma once

/* internal state shared by the remote ptrace translation units. */

#include "process/maps.h"
#include "remote/remote_inject.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/user.h>

#define REMOTE_STACK_ALIGNMENT 16U

typedef struct saved_context {
    struct user_regs_struct registers;
    unsigned char *xstate;
    size_t xstate_size;
    uint64_t signal_mask;
    /* dr0--dr3, dr6 and dr7; slots 4 and 5 are unused. */
    unsigned long debug_registers[8];
} saved_context_t;

/* evidence retained when a remote syscall stops unexpectedly. */
typedef struct remote_syscall_stop {
    int status_available;
    int siginfo_available;
    int registers_available;
    /* this records instruction advancement, not syscall success. */
    int instruction_completed;
    int signal_number;
    unsigned int ptrace_event;
    int signal_code;
    uintptr_t instruction_pointer;
    uintptr_t expected_instruction_pointer;
    unsigned long accumulator;
    unsigned long original_accumulator;
} remote_syscall_stop_t;

/*
 * state for one injection session.
 *
 * zero-initialize the object before setting `tid`. each mutating operation
 * updates the flags needed by ptrace_restore_and_detach(). do not copy or
 * reuse a live session. the coordinator owns `context.xstate` and
 * `stack_backup`; the restore path does not free them.
 */
typedef struct injection_state {
    pid_t tid;
    int attached;
    int stopped;
    int context_saved;
    int signal_mask_modified;
    int debug_registers_modified;
    int mapping_live;
    int deferred_signal;
    uintptr_t syscall_instruction;
    uintptr_t mapping;
    size_t mapping_size;
    uintptr_t stack_workspace;
    size_t stack_workspace_size;
    unsigned char *stack_backup;
    int stack_workspace_active;
    saved_context_t context;
    remote_syscall_stop_t syscall_stop;
} injection_state_t;

/*
 * seize and stop the target. failure can still leave `state->attached` set,
 * in which case normal cleanup is required.
 */
int ptrace_target_seize(injection_state_t *state);

int ptrace_registers_set(pid_t pid,
                         const struct user_regs_struct *registers);

/*
 * save all restorable thread state. any allocated xstate buffer remains owned
 * by the coordinator after failure.
 */
int ptrace_context_save(injection_state_t *state);

int ptrace_signal_delivery_block(injection_state_t *state);

int ptrace_debug_registers_disable(injection_state_t *state);

/*
 * arm hardware breakpoint slot zero. dr6, dr0 or dr7 may have changed even
 * when this fails, so the session still needs normal cleanup.
 */
int ptrace_completion_breakpoint_arm(injection_state_t *state,
                                     uintptr_t address);

/* return 1 if cet shadow stacks are inactive or unsupported. -- need to support this eventually */
int ptrace_shadow_stack_disabled(pid_t pid);

/* return 1 if syscall user dispatch is inactive or unsupported. */
int ptrace_syscall_user_dispatch_disabled(pid_t pid);

/*
 * stop at a non-restarting syscall exit and record its instruction address.
 * asynchronous signal-delivery stops are passed through while searching.
 */
int ptrace_wait_for_safe_syscall_exit(injection_state_t *state);

/*
 * execute one syscall in the stopped target.
 *
 * registers are restored before return whenever possible. `syscall_stop` is
 * replaced on each call with any available evidence from a rejected stop.
 * `result` is valid only on success; it may be written before a later register
 * restoration failure.
 */
int ptrace_remote_syscall(injection_state_t *state, long number,
                          uintptr_t argument1, uintptr_t argument2,
                          uintptr_t argument3, uintptr_t argument4,
                          uintptr_t argument5, uintptr_t argument6,
                          long *result);

/* linux reserves -4095 through -1 for syscall errors. */
int remote_syscall_result_failed(long result);

/*
 * save a scratch region below the target's stack pointer.
 *
 * the region preserves the amd64 red zone and stays inside the writable stack
 * mapping. the coordinator owns the backup. the caller marks the region active
 * immediately before injected code can modify it.
 */
int ptrace_stack_workspace_prepare(injection_state_t *state,
                                   const process_maps_t *maps,
                                   uintptr_t *stack_top);

/* run until the exact completion breakpoint. cleanup remains with the caller. */
int ptrace_run_to_completion(injection_state_t *state,
                             uintptr_t expected_rip,
                             struct user_regs_struct *registers);

/*
 * run injected code and sample its two clock_nanosleep entries.
 *
 * the callback runs while the thread remains at the syscall-entry stop and
 * must not alter ptrace state. success requires direct then selected samples,
 * followed by the completion breakpoint. other target threads remain live.
 */
int ptrace_run_and_sample(injection_state_t *state,
                          uintptr_t expected_rip,
                          const remote_sample_view_t *sample_template,
                          remote_sample_fn sample, void *sample_context,
                          struct user_regs_struct *registers);

/*
 * best-effort restore, unmap and detach.
 *
 * `*context_restored` must start at zero and is set only after all saved thread
 * state has been restored. stack restoration, unmapping and detach are still
 * attempted independently. the first cleanup error is retained. this function
 * does not free heap buffers.
 */
int ptrace_restore_and_detach(injection_state_t *state,
                              int *context_restored);
