#include "remote/remote_internal.h"
#include "remote/remote_process.h"

#include <elf.h>
#include <errno.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>

#ifndef NT_X86_SHSTK
#define NT_X86_SHSTK 0x204
#endif

#ifndef PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG
#define PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG 0x4211
struct ptrace_sud_config {
    uint64_t mode;
    uint64_t selector;
    uint64_t offset;
    uint64_t len;
};
#endif

#define XSTATE_BUFFER_SIZE (64U * 1024U)
#define STACK_RED_ZONE_SIZE 128U
#define STACK_WORKSPACE_SIZE (64U * 1024U)
#define TRACE_STOP_TIMEOUT_MS 2000L
#define SYSCALL_EXIT_TIMEOUT_MS 5000L
#define REMOTE_SYSCALL_TIMEOUT_MS 2000L
#define PAYLOAD_TIMEOUT_MS 10000L
#ifndef X86_EFLAGS_TF
#define X86_EFLAGS_TF (1UL << 8)
#endif
#ifndef X86_EFLAGS_RF
#define X86_EFLAGS_RF (1UL << 16)
#endif
#define X86_DR6_B0 1UL
#define X86_DR7_L0 1UL
#define KERNEL_ERESTARTSYS 512L
#define KERNEL_ERESTARTNOINTR 513L
#define KERNEL_ERESTARTNOHAND 514L
#define KERNEL_ERESTART_RESTARTBLOCK 516L

static int make_deadline(long timeout_ms, struct timespec *deadline) {
    if (clock_gettime(CLOCK_MONOTONIC, deadline) != 0)
        return 0;
    deadline->tv_sec += timeout_ms / 1000L;
    deadline->tv_nsec += (timeout_ms % 1000L) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec++;
        deadline->tv_nsec -= 1000000000L;
    }
    return 1;
}

static int deadline_expired(const struct timespec *deadline) {
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    return now.tv_sec > deadline->tv_sec ||
           (now.tv_sec == deadline->tv_sec &&
            now.tv_nsec >= deadline->tv_nsec);
}

static int wait_for_tracee(injection_state_t *state,
                           const struct timespec *deadline, int *status) {
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000L};

    for (;;) {
        pid_t waited = waitpid(state->tid, status, __WALL | WNOHANG);

        if (waited == state->tid) {
            if (WIFSTOPPED(*status)) {
                state->stopped = 1;
                return 1;
            }
            if (WIFEXITED(*status) || WIFSIGNALED(*status)) {
                state->attached = 0;
                state->stopped = 0;
                errno = ESRCH;
                return 0;
            }
            continue;
        }
        if (waited < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }

        int expired = deadline_expired(deadline);

        if (expired < 0)
            return 0;
        if (expired) {
            errno = ETIMEDOUT;
            return 0;
        }
        (void)nanosleep(&pause, NULL);
    }
}

static int wait_with_timeout(injection_state_t *state, long timeout_ms,
                             int *status) {
    struct timespec deadline;

    return make_deadline(timeout_ms, &deadline) &&
           wait_for_tracee(state, &deadline, status);
}

static int interrupt_and_stop(injection_state_t *state) {
    int status;

    if (state->stopped)
        return 1;
    if (ptrace(PTRACE_INTERRUPT, state->tid, NULL, NULL) != 0)
        return 0;
    if (!wait_with_timeout(state, TRACE_STOP_TIMEOUT_MS, &status))
        return 0;
    if (WSTOPSIG(status) != SIGTRAP ||
        (unsigned int)status >> 16 != PTRACE_EVENT_STOP) {
        errno = EPROTO;
        return 0;
    }
    return 1;
}

int ptrace_target_seize(injection_state_t *state) {
    const unsigned long options = PTRACE_O_TRACESYSGOOD;

    if (ptrace(PTRACE_SEIZE, state->tid, NULL,
               (void *)(uintptr_t)options) != 0)
        return 0;
    state->attached = 1;
    return interrupt_and_stop(state);
}

static int get_registers(pid_t pid, struct user_regs_struct *registers) {
    struct iovec vector = {
        .iov_base = registers,
        .iov_len = sizeof(*registers),
    };

    if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS,
               &vector) != 0)
        return 0;
    if (vector.iov_len != sizeof(*registers)) {
        errno = EPROTO;
        return 0;
    }
    return 1;
}

int ptrace_registers_set(pid_t pid,
                         const struct user_regs_struct *registers) {
    struct iovec vector = {
        .iov_base = (void *)registers,
        .iov_len = sizeof(*registers),
    };

    return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS,
                  &vector) == 0;
}

static size_t debug_register_offset(unsigned int index) {
    return offsetof(struct user, u_debugreg) +
           index * sizeof(((struct user *)0)->u_debugreg[0]);
}

static int peek_debug_register(pid_t tid, unsigned int index,
                               unsigned long *value) {
    long result;

    errno = 0;
    result = ptrace(PTRACE_PEEKUSER, tid,
                    (void *)(uintptr_t)debug_register_offset(index), NULL);
    if (result == -1 && errno != 0)
        return 0;
    *value = (unsigned long)result;
    return 1;
}

static int poke_debug_register(pid_t tid, unsigned int index,
                               unsigned long value) {
    return ptrace(PTRACE_POKEUSER, tid,
                  (void *)(uintptr_t)debug_register_offset(index),
                  (void *)(uintptr_t)value) == 0;
}

static int get_signal_mask(pid_t tid, uint64_t *mask) {
    return ptrace(PTRACE_GETSIGMASK, tid, (void *)(uintptr_t)sizeof(*mask),
                  mask) == 0;
}

static int set_signal_mask(pid_t tid, const uint64_t *mask) {
    return ptrace(PTRACE_SETSIGMASK, tid, (void *)(uintptr_t)sizeof(*mask),
                  (void *)mask) == 0;
}

int ptrace_context_save(injection_state_t *state) {
    struct iovec vector;

    if (!get_registers(state->tid, &state->context.registers))
        return 0;
    state->context.xstate = malloc(XSTATE_BUFFER_SIZE);
    if (state->context.xstate == NULL)
        return 0;
    vector.iov_base = state->context.xstate;
    vector.iov_len = XSTATE_BUFFER_SIZE;
    if (ptrace(PTRACE_GETREGSET, state->tid,
               (void *)(uintptr_t)NT_X86_XSTATE, &vector) != 0)
        return 0;
    if (vector.iov_len < 576 || vector.iov_len > XSTATE_BUFFER_SIZE) {
        errno = EPROTO;
        return 0;
    }
    state->context.xstate_size = vector.iov_len;
    if (!get_signal_mask(state->tid, &state->context.signal_mask))
        return 0;
    for (unsigned int i = 0; i < 4; i++) {
        if (!peek_debug_register(state->tid, i,
                                 &state->context.debug_registers[i]))
            return 0;
    }
    if (!peek_debug_register(state->tid, 6,
                             &state->context.debug_registers[6]) ||
        !peek_debug_register(state->tid, 7,
                             &state->context.debug_registers[7]))
        return 0;
    state->context_saved = 1;
    return 1;
}

static int restore_debug_registers(injection_state_t *state) {
    int ok = 1;

    if (!state->debug_registers_modified)
        return 1;
    if (!poke_debug_register(state->tid, 7, 0))
        ok = 0;
    for (unsigned int i = 0; i < 4; i++) {
        if (!poke_debug_register(state->tid, i,
                                 state->context.debug_registers[i]))
            ok = 0;
    }
    if (!poke_debug_register(state->tid, 6,
                             state->context.debug_registers[6]))
        ok = 0;
    if (!poke_debug_register(state->tid, 7,
                             state->context.debug_registers[7]))
        ok = 0;
    if (ok)
        state->debug_registers_modified = 0;
    return ok;
}

static int restore_context(injection_state_t *state) {
    struct iovec vector;
    int first_errno = 0;
    int ok = 1;

    if (!state->context_saved)
        return 1;
    if (!restore_debug_registers(state)) {
        first_errno = errno;
        ok = 0;
    }
    if (state->signal_mask_modified &&
        !set_signal_mask(state->tid, &state->context.signal_mask)) {
        if (first_errno == 0)
            first_errno = errno;
        ok = 0;
    } else {
        state->signal_mask_modified = 0;
    }
    vector.iov_base = state->context.xstate;
    vector.iov_len = state->context.xstate_size;
    if (ptrace(PTRACE_SETREGSET, state->tid,
               (void *)(uintptr_t)NT_X86_XSTATE, &vector) != 0) {
        if (first_errno == 0)
            first_errno = errno;
        ok = 0;
    }
    if (!ptrace_registers_set(state->tid, &state->context.registers)) {
        if (first_errno == 0)
            first_errno = errno;
        ok = 0;
    }
    if (!ok)
        errno = first_errno != 0 ? first_errno : EIO;
    return ok;
}

int ptrace_signal_delivery_block(injection_state_t *state) {
    uint64_t mask = UINT64_MAX;

    mask &= ~(UINT64_C(1) << (SIGKILL - 1));
    mask &= ~(UINT64_C(1) << (SIGSTOP - 1));
    if (!set_signal_mask(state->tid, &mask))
        return 0;
    state->signal_mask_modified = 1;
    return 1;
}

int ptrace_debug_registers_disable(injection_state_t *state) {
    if (!poke_debug_register(state->tid, 7, 0))
        return 0;
    state->debug_registers_modified = 1;
    return 1;
}

int ptrace_completion_breakpoint_arm(injection_state_t *state,
                                     uintptr_t address) {
    if (!ptrace_debug_registers_disable(state))
        return 0;
    if (!poke_debug_register(state->tid, 6, 0) ||
        !poke_debug_register(state->tid, 0, address) ||
        !poke_debug_register(state->tid, 7, X86_DR7_L0))
        return 0;
    return 1;
}

int ptrace_shadow_stack_disabled(pid_t pid) {
    unsigned char state[64] = {0};
    struct iovec vector = {.iov_base = state, .iov_len = sizeof(state)};

    errno = 0;
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_X86_SHSTK,
               &vector) != 0) {
        if (errno == EINVAL || errno == EIO || errno == ENODEV)
            return 1;
        return 0;
    }
    for (size_t i = 0; i < vector.iov_len; i++) {
        if (state[i] != 0) {
            errno = ENOTSUP;
            return 0;
        }
    }
    return 1;
}

int ptrace_syscall_user_dispatch_disabled(pid_t pid) {
#if defined(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG) && \
    defined(PR_SYS_DISPATCH_OFF)
    struct ptrace_sud_config config = {0};

    errno = 0;
    if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
               (void *)(uintptr_t)sizeof(config), &config) != 0) {
        if (errno == EINVAL || errno == EIO)
            return 1;
        return 0;
    }
    if (config.mode != PR_SYS_DISPATCH_OFF) {
        errno = ENOTSUP;
        return 0;
    }
#else
    (void)pid;
#endif
    return 1;
}

static int kernel_restart_result(int64_t result) {
    return result == -KERNEL_ERESTARTSYS ||
           result == -KERNEL_ERESTARTNOINTR ||
           result == -KERNEL_ERESTARTNOHAND ||
           result == -KERNEL_ERESTART_RESTARTBLOCK;
}

static void remember_asynchronous_signal(injection_state_t *state,
                                         int status) {
    siginfo_t info;
    int signal_number;

    if (!WIFSTOPPED(status) || (unsigned int)status >> 16 != 0)
        return;
    signal_number = WSTOPSIG(status);
    if (signal_number <= 0 || signal_number > SIGRTMAX)
        return;
    if (ptrace(PTRACE_GETSIGINFO, state->tid, NULL, &info) == 0 &&
        info.si_code <= 0 && state->deferred_signal == 0)
        state->deferred_signal = signal_number;
}

static int stable_syscall_exit(injection_state_t *state) {
    struct ptrace_syscall_info info = {0};
    struct user_regs_struct registers;
    unsigned char opcode[2];
    long count;
    size_t minimum_size =
        offsetof(struct ptrace_syscall_info, exit.is_error) +
        sizeof(info.exit.is_error);

    errno = 0;
    count = ptrace(PTRACE_GET_SYSCALL_INFO, state->tid,
                   (void *)(uintptr_t)sizeof(info), &info);
    if (count < 0)
        return -1;
    if ((size_t)count < minimum_size || info.op != PTRACE_SYSCALL_INFO_EXIT)
        return 0;
    if (kernel_restart_result(info.exit.rval))
        return 0;
    if (!get_registers(state->tid, &registers))
        return -1;
    if ((long)registers.orig_rax == -1 || registers.rip < 2 ||
        info.instruction_pointer != registers.rip ||
        (int64_t)registers.rax != info.exit.rval ||
        !remote_memory_read(state->tid, registers.rip - 2, opcode,
                            sizeof(opcode))) {
        errno = EPROTO;
        return -1;
    }
    if (opcode[0] != 0x0f || opcode[1] != 0x05) {
        errno = ENOTSUP;
        return -1;
    }
    state->syscall_instruction = registers.rip - 2;
    return 1;
}

int ptrace_wait_for_safe_syscall_exit(injection_state_t *state) {
    struct timespec deadline;
    int deliver_signal = 0;

    if (!make_deadline(SYSCALL_EXIT_TIMEOUT_MS, &deadline))
        return 0;

    for (unsigned int stop_count = 0; stop_count < 256; stop_count++) {
        int status;
        int exit_stop;
        int wait_errno;
        unsigned int event;
        int signal_number;
        siginfo_t signal_info;

        if (ptrace(PTRACE_SYSCALL, state->tid, NULL,
                   (void *)(uintptr_t)deliver_signal) != 0)
            return 0;
        state->stopped = 0;
        deliver_signal = 0;
        if (!wait_for_tracee(state, &deadline, &status)) {
            wait_errno = errno;
            if (wait_errno == ETIMEDOUT && state->attached)
                (void)interrupt_and_stop(state);
            errno = wait_errno;
            return 0;
        }

        signal_number = WSTOPSIG(status);
        event = (unsigned int)status >> 16;
        if (signal_number == (SIGTRAP | 0x80) && event == 0) {
            exit_stop = stable_syscall_exit(state);
            if (exit_stop < 0)
                return 0;
            if (exit_stop > 0)
                return 1;
            continue;
        }
        if (event != 0) {
            errno = EBUSY;
            return 0;
        }

        errno = 0;
        if (ptrace(PTRACE_GETSIGINFO, state->tid, NULL, &signal_info) != 0) {
            if (errno == EINVAL)
                errno = EBUSY;
            return 0;
        }
        deliver_signal = signal_number;
    }

    errno = ELOOP;
    return 0;
}

int ptrace_remote_syscall(injection_state_t *state, long number,
                          uintptr_t argument1, uintptr_t argument2,
                          uintptr_t argument3, uintptr_t argument4,
                          uintptr_t argument5, uintptr_t argument6,
                          long *result) {
    struct user_regs_struct saved;
    struct user_regs_struct registers;
    siginfo_t signal_info;
    int status;
    int operation_ok = 0;
    int operation_errno = 0;

    memset(&state->syscall_stop, 0, sizeof(state->syscall_stop));
    state->syscall_stop.expected_instruction_pointer =
        state->syscall_instruction + 2;

    if (!get_registers(state->tid, &saved))
        return 0;
    registers = saved;
    registers.rax = (unsigned long)number;
    registers.orig_rax = (unsigned long)-1;
    registers.rdi = argument1;
    registers.rsi = argument2;
    registers.rdx = argument3;
    registers.r10 = argument4;
    registers.r8 = argument5;
    registers.r9 = argument6;
    registers.rip = state->syscall_instruction;
    registers.eflags &= ~(X86_EFLAGS_TF | X86_EFLAGS_RF);

    if (!ptrace_registers_set(state->tid, &registers) ||
        ptrace(PTRACE_SINGLESTEP, state->tid, NULL, NULL) != 0)
        goto out;
    state->stopped = 0;
    if (!wait_with_timeout(state, REMOTE_SYSCALL_TIMEOUT_MS, &status)) {
        operation_errno = errno;
        if (operation_errno == ETIMEDOUT && state->attached)
            (void)interrupt_and_stop(state);
        goto out;
    }
    state->syscall_stop.status_available = 1;
    state->syscall_stop.signal_number = WSTOPSIG(status);
    state->syscall_stop.ptrace_event = (unsigned int)status >> 16;
    if (ptrace(PTRACE_GETSIGINFO, state->tid, NULL, &signal_info) == 0) {
        state->syscall_stop.siginfo_available = 1;
        state->syscall_stop.signal_code = signal_info.si_code;
    }
    if (get_registers(state->tid, &registers)) {
        state->syscall_stop.registers_available = 1;
        state->syscall_stop.instruction_pointer = registers.rip;
        state->syscall_stop.accumulator = registers.rax;
        state->syscall_stop.original_accumulator = registers.orig_rax;
        state->syscall_stop.instruction_completed =
            registers.rip ==
                state->syscall_stop.expected_instruction_pointer &&
            registers.orig_rax == (unsigned long)number;
    }
    if (state->syscall_stop.signal_number != SIGTRAP ||
        state->syscall_stop.ptrace_event != 0 ||
        !state->syscall_stop.siginfo_available ||
        (state->syscall_stop.signal_code != TRAP_BRKPT &&
         state->syscall_stop.signal_code != TRAP_TRACE) ||
        !state->syscall_stop.registers_available ||
        !state->syscall_stop.instruction_completed) {
        remember_asynchronous_signal(state, status);
        operation_errno = EPROTO;
        goto out;
    }
    *result = (long)registers.rax;
    operation_ok = 1;

out:
    if (!operation_ok && operation_errno == 0)
        operation_errno = errno != 0 ? errno : EIO;
    if (!state->stopped || !ptrace_registers_set(state->tid, &saved)) {
        operation_ok = 0;
        operation_errno = errno != 0 ? errno : EIO;
    }
    errno = operation_ok ? 0 : operation_errno;
    return operation_ok;
}

int remote_syscall_result_failed(long result) {
    return result < 0 && result >= -4095;
}

static int remote_munmap(injection_state_t *state) {
    long result;

    if (!state->mapping_live)
        return 1;
    if (!ptrace_remote_syscall(state, SYS_munmap, state->mapping,
                               state->mapping_size, 0, 0, 0, 0, &result)) {
        if (state->syscall_stop.instruction_completed &&
            (long)state->syscall_stop.accumulator == 0)
            state->mapping_live = 0;
        return 0;
    }
    if (remote_syscall_result_failed(result)) {
        errno = (int)-result;
        return 0;
    }
    state->mapping_live = 0;
    return 1;
}

int ptrace_stack_workspace_prepare(injection_state_t *state,
                                   const process_maps_t *maps,
                                   uintptr_t *stack_top) {
    const process_mapping_t *stack;
    const uintptr_t saved_rsp = state->context.registers.rsp;
    uintptr_t top;
    uintptr_t low;

    stack = process_maps_find(maps, saved_rsp);
    if (!remote_mapping_is_writable_stack(stack) ||
        saved_rsp < STACK_RED_ZONE_SIZE ||
        saved_rsp - STACK_RED_ZONE_SIZE < STACK_WORKSPACE_SIZE) {
        errno = ENOTSUP;
        return 0;
    }

    top = (saved_rsp - STACK_RED_ZONE_SIZE) &
          ~((uintptr_t)REMOTE_STACK_ALIGNMENT - 1U);
    low = top - STACK_WORKSPACE_SIZE;
    if (low < stack->start || top > stack->end ||
        process_maps_find(maps, low) != stack ||
        process_maps_find(maps, top - 1U) != stack) {
        errno = ENOTSUP;
        return 0;
    }

    state->stack_backup = malloc(STACK_WORKSPACE_SIZE);
    if (state->stack_backup == NULL)
        return 0;
    if (!remote_memory_read(state->tid, low, state->stack_backup,
                            STACK_WORKSPACE_SIZE))
        return 0;

    state->stack_workspace = low;
    state->stack_workspace_size = STACK_WORKSPACE_SIZE;
    *stack_top = top;
    return 1;
}

static int restore_stack_workspace(injection_state_t *state) {
    if (!state->stack_workspace_active)
        return 1;
    if (state->stack_backup == NULL || state->stack_workspace_size == 0) {
        errno = EPROTO;
        return 0;
    }
    if (!remote_memory_write(state->tid, state->stack_workspace,
                             state->stack_backup,
                             state->stack_workspace_size))
        return 0;
    state->stack_workspace_active = 0;
    return 1;
}

static int accept_completion_breakpoint(
    injection_state_t *state, int status, uintptr_t expected_rip,
    struct user_regs_struct *registers) {
    siginfo_t signal_info;
    unsigned long dr6;

    if (WSTOPSIG(status) != SIGTRAP ||
        (unsigned int)status >> 16 != 0 ||
        ptrace(PTRACE_GETSIGINFO, state->tid, NULL, &signal_info) != 0 ||
        signal_info.si_code != TRAP_HWBKPT ||
        !get_registers(state->tid, registers) ||
        registers->rip != expected_rip ||
        !peek_debug_register(state->tid, 6, &dr6) ||
        (dr6 & X86_DR6_B0) == 0) {
        remember_asynchronous_signal(state, status);
        errno = EPROTO;
        return 0;
    }
    if (!poke_debug_register(state->tid, 7, 0))
        return 0;
    return 1;
}

int ptrace_run_to_completion(injection_state_t *state,
                             uintptr_t expected_rip,
                             struct user_regs_struct *registers) {
    int status;

    if (ptrace(PTRACE_CONT, state->tid, NULL, NULL) != 0)
        return 0;
    state->stopped = 0;
    if (!wait_with_timeout(state, PAYLOAD_TIMEOUT_MS, &status)) {
        int wait_errno = errno;

        if (wait_errno == ETIMEDOUT && state->attached)
            (void)interrupt_and_stop(state);
        errno = wait_errno;
        return 0;
    }
    return accept_completion_breakpoint(state, status, expected_rip,
                                        registers);
}

static int sample_template_valid(pid_t tid,
                                 const remote_sample_view_t *sample) {
    if (sample == NULL || sample->tid != tid ||
        sample->payload_rx_base == 0 ||
        sample->payload_rx_size == 0 ||
        sample->payload_rx_size > UINTPTR_MAX - sample->payload_rx_base)
        return 0;

    if (sample->technique == SPOOF_TECHNIQUE_DESYNC) {
        return sample->synthetic_workspace_base == 0 &&
               sample->synthetic_workspace_size == 0 &&
               sample->synthetic_plan == NULL;
    }
    if (sample->technique != SPOOF_TECHNIQUE_SYNTHETIC ||
        sample->synthetic_workspace_base == 0 ||
        sample->synthetic_workspace_size == 0 ||
        sample->synthetic_workspace_size >
            UINTPTR_MAX - sample->synthetic_workspace_base ||
        sample->synthetic_plan == NULL ||
        !synthetic_plan_validate(sample->synthetic_plan))
        return 0;

    return sample->synthetic_plan->workspace_base ==
               sample->synthetic_workspace_base &&
           sample->synthetic_plan->workspace_size ==
               sample->synthetic_workspace_size;
}

int ptrace_run_and_sample(injection_state_t *state,
                          uintptr_t expected_rip,
                          const remote_sample_view_t *sample_template,
                          remote_sample_fn sample, void *sample_context,
                          struct user_regs_struct *registers) {
    unsigned int nanosleep_entries = 0;
    spoof_technique_t technique;

    if (sample == NULL ||
        !sample_template_valid(state->tid, sample_template)) {
        errno = EINVAL;
        return 0;
    }
    technique = sample_template->technique;
    if (ptrace(PTRACE_SYSCALL, state->tid, NULL, NULL) != 0)
        return 0;
    state->stopped = 0;

    for (unsigned int stop_count = 0; stop_count < 32; stop_count++) {
        struct ptrace_syscall_info syscall_info = {0};
        const size_t entry_size =
            offsetof(struct ptrace_syscall_info, entry.nr) +
            sizeof(syscall_info.entry.nr);
        int status;

        if (!wait_with_timeout(state, PAYLOAD_TIMEOUT_MS, &status)) {
            int wait_errno = errno;

            if (wait_errno == ETIMEDOUT && state->attached)
                (void)interrupt_and_stop(state);
            errno = wait_errno;
            return 0;
        }

        if (WSTOPSIG(status) == (SIGTRAP | 0x80) &&
            (unsigned int)status >> 16 == 0) {
            long size = ptrace(PTRACE_GET_SYSCALL_INFO, state->tid,
                               (void *)(uintptr_t)sizeof(syscall_info),
                               &syscall_info);

            if (size < 0)
                return 0;
            if ((size_t)size < entry_size) {
                errno = EPROTO;
                return 0;
            }
            if (syscall_info.op == PTRACE_SYSCALL_INFO_ENTRY &&
                syscall_info.entry.nr == SYS_clock_nanosleep) {
                remote_sample_view_t current_sample = *sample_template;
                remote_sample_phase_t phase;

                nanosleep_entries++;
                if (nanosleep_entries == 1)
                    phase = REMOTE_SAMPLE_PHASE_DIRECT;
                else if (nanosleep_entries == 2)
                    phase = technique == SPOOF_TECHNIQUE_DESYNC
                                ? REMOTE_SAMPLE_PHASE_DESYNC
                                : REMOTE_SAMPLE_PHASE_SYNTHETIC;
                else {
                    errno = EPROTO;
                    return 0;
                }
                current_sample.phase = phase;
                if (!sample(&current_sample, sample_context)) {
                    if (errno == 0)
                        errno = ECANCELED;
                    return 0;
                }
            }

            if (ptrace(PTRACE_SYSCALL, state->tid, NULL, NULL) != 0)
                return 0;
            state->stopped = 0;
            continue;
        }

        if (!accept_completion_breakpoint(state, status, expected_rip,
                                          registers))
            return 0;
        if (nanosleep_entries != 2) {
            errno = EPROTO;
            return 0;
        }
        return 1;
    }

    errno = ELOOP;
    return 0;
}

int ptrace_restore_and_detach(injection_state_t *state,
                              int *context_restored) {
    int first_errno = 0;
    int mapping_ok = 1;
    int stack_ok = 1;
    int context_ok = 1;
    int detach_ok = 1;

    if (!state->attached)
        return state->mapping_live ? 0 : 1;
    if (!state->stopped && !interrupt_and_stop(state)) {
        first_errno = errno;
        context_ok = 0;
    }
    if (state->stopped && !restore_stack_workspace(state)) {
        if (first_errno == 0)
            first_errno = errno;
        stack_ok = 0;
    }
    if (state->stopped && state->mapping_live && !remote_munmap(state)) {
        if (first_errno == 0)
            first_errno = errno;
        mapping_ok = 0;
    }
    if (state->stopped && !restore_context(state)) {
        if (first_errno == 0)
            first_errno = errno;
        context_ok = 0;
    }
    if (state->context_saved && context_ok)
        *context_restored = 1;

    if (state->stopped && stack_ok && context_ok) {
        if (ptrace(PTRACE_DETACH, state->tid, NULL,
                   (void *)(uintptr_t)state->deferred_signal) != 0) {
            if (first_errno == 0)
                first_errno = errno;
            detach_ok = 0;
        } else {
            state->attached = 0;
            state->stopped = 0;
        }
    } else {
        detach_ok = 0;
    }

    if (!mapping_ok || !stack_ok || !context_ok || !detach_ok)
        errno = first_errno != 0 ? first_errno : EIO;
    return mapping_ok && stack_ok && context_ok && detach_ok;
}
