#include "verify/ptrace_session.h"

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define VERIFIER_PTRACE_OPTIONS                                         \
    (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC | PTRACE_O_TRACECLONE | \
     PTRACE_O_EXITKILL)

typedef struct traced_task {
    pid_t tid;
    int options_set;
    int awaiting_initial_stop;
} traced_task_t;

typedef struct task_table {
    traced_task_t *items;
    size_t count;
    size_t capacity;
} task_table_t;

typedef struct verifier_ptrace_session {
    pid_t leader_tid;
    task_table_t tasks;
    verifier_ptrace_sample_fn sample;
    void *sample_context;
    int leader_status;
    int leader_terminal;
} verifier_ptrace_session_t;

static int failure_errno(void) {
    return errno != 0 ? errno : EIO;
}

static int wait_for_tracee(pid_t tid, int *status) {
    pid_t waited;

    do {
        waited = waitpid(tid, status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) {
        int wait_errno = errno;

        perror("waitpid");
        errno = wait_errno;
        return 0;
    }
    return 1;
}

static int wait_for_any_tracee(pid_t *tid, int *status) {
    pid_t waited;

    do {
        waited = waitpid(-1, status, __WALL);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) {
        int wait_errno = errno;

        perror("waitpid");
        errno = wait_errno;
        return 0;
    }
    *tid = waited;
    return 1;
}

static traced_task_t *find_task(task_table_t *table, pid_t tid) {
    for (size_t i = 0; i < table->count; i++) {
        if (table->items[i].tid == tid)
            return &table->items[i];
    }
    return NULL;
}

static traced_task_t *add_task(task_table_t *table, pid_t tid,
                               int options_set,
                               int awaiting_initial_stop) {
    traced_task_t *task = find_task(table, tid);

    if (task != NULL)
        return task;
    if (table->count == table->capacity) {
        size_t capacity;
        traced_task_t *items;

        if (table->capacity > SIZE_MAX / 2) {
            errno = EOVERFLOW;
            return NULL;
        }
        capacity = table->capacity == 0 ? 4 : table->capacity * 2;
        if (capacity > SIZE_MAX / sizeof(*table->items)) {
            errno = EOVERFLOW;
            return NULL;
        }
        items = realloc(table->items,
                        capacity * sizeof(*table->items));
        if (items == NULL)
            return NULL;
        table->items = items;
        table->capacity = capacity;
    }

    task = &table->items[table->count++];
    *task = (traced_task_t){
        .tid = tid,
        .options_set = options_set,
        .awaiting_initial_stop = awaiting_initial_stop,
    };
    return task;
}

static void remove_task(task_table_t *table, pid_t tid) {
    for (size_t i = 0; i < table->count; i++) {
        if (table->items[i].tid != tid)
            continue;
        table->items[i] = table->items[table->count - 1];
        table->count--;
        return;
    }
}

static int set_task_options(pid_t tid) {
    if (ptrace(PTRACE_SETOPTIONS, tid, NULL,
               (void *)(uintptr_t)(unsigned long)
                   VERIFIER_PTRACE_OPTIONS) == 0)
        return 1;

    int ptrace_errno = errno;

    fprintf(stderr, "ptrace setoptions tid %ld: %s\n", (long)tid,
            strerror(ptrace_errno));
    errno = ptrace_errno;
    return 0;
}

static int resume_task(pid_t tid, int signal_number) {
    if (ptrace(PTRACE_SYSCALL, tid, NULL,
               (void *)(uintptr_t)(unsigned int)signal_number) == 0)
        return 1;

    int ptrace_errno = errno;

    fprintf(stderr, "ptrace syscall tid %ld: %s\n", (long)tid,
            strerror(ptrace_errno));
    errno = ptrace_errno;
    return 0;
}

static void remember_leader_status(verifier_ptrace_session_t *session,
                                   pid_t tid, int status) {
    if (tid != session->leader_tid ||
        (!WIFEXITED(status) && !WIFSIGNALED(status)))
        return;
    session->leader_status = status;
    session->leader_terminal = 1;
}

static void terminate_tracee(verifier_ptrace_session_t *session) {
    int status = session->leader_status;

    if (ptrace(PTRACE_KILL, session->leader_tid, NULL, NULL) != 0 &&
        errno != ESRCH)
        perror("ptrace kill");
    if (!session->leader_terminal &&
        wait_for_tracee(session->leader_tid, &status))
        remember_leader_status(session, session->leader_tid, status);
}

static void terminate_trace_group(verifier_ptrace_session_t *session) {
    int status;

    if (kill(session->leader_tid, SIGKILL) != 0 && errno != ESRCH)
        perror("kill tracee group");

    while (session->tasks.count != 0) {
        pid_t tid;

        if (!wait_for_any_tracee(&tid, &status)) {
            if (errno == ECHILD)
                session->tasks.count = 0;
            break;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            remember_leader_status(session, tid, status);
            remove_task(&session->tasks, tid);
            continue;
        }
        if (WIFSTOPPED(status))
            (void)ptrace(PTRACE_KILL, tid, NULL, NULL);
    }
}

static int trace_tasks(verifier_ptrace_session_t *session) {
    if (add_task(&session->tasks, session->leader_tid, 1, 0) == NULL) {
        int task_errno = failure_errno();

        fprintf(stderr, "out of memory tracking tracee tasks\n");
        terminate_tracee(session);
        errno = task_errno;
        return 0;
    }
    if (!resume_task(session->leader_tid, 0))
        return 0;

    while (session->tasks.count != 0) {
        struct __ptrace_syscall_info syscall_info = {0};
        traced_task_t *task;
        pid_t tid;
        int status;
        int deliver_signal = 0;
        unsigned int event;
        int was_initial_stop;

        if (!wait_for_any_tracee(&tid, &status))
            return 0;
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            remember_leader_status(session, tid, status);
            remove_task(&session->tasks, tid);
            continue;
        }
        if (!WIFSTOPPED(status)) {
            fprintf(stderr, "tracee tid %ld entered an unexpected wait "
                            "state\n",
                    (long)tid);
            errno = EPROTO;
            return 0;
        }

        task = find_task(&session->tasks, tid);
        if (task == NULL) {
            task = add_task(&session->tasks, tid, 0, 1);
            if (task == NULL) {
                int task_errno = failure_errno();

                fprintf(stderr, "out of memory tracking tracee tid %ld\n",
                        (long)tid);
                errno = task_errno;
                return 0;
            }
        }
        was_initial_stop = task->awaiting_initial_stop;
        if (!task->options_set) {
            if (!set_task_options(tid))
                return 0;
            task->options_set = 1;
        }
        task->awaiting_initial_stop = 0;
        event = (unsigned int)status >> 16;

        if (WSTOPSIG(status) == (SIGTRAP | 0x80)) {
            const size_t entry_size =
                offsetof(struct __ptrace_syscall_info, entry.nr) +
                sizeof(syscall_info.entry.nr);
            long size = ptrace(PTRACE_GET_SYSCALL_INFO, tid,
                               sizeof(syscall_info), &syscall_info);

            if (size < 0) {
                int ptrace_errno = errno;

                fprintf(stderr,
                        "ptrace get syscall info tid %ld: %s\n",
                        (long)tid, strerror(ptrace_errno));
                errno = ptrace_errno;
                return 0;
            }
            if ((size_t)size < entry_size) {
                fprintf(stderr,
                        "short ptrace syscall info for tid %ld\n",
                        (long)tid);
                errno = EPROTO;
                return 0;
            }
            if (syscall_info.op == PTRACE_SYSCALL_INFO_ENTRY &&
                syscall_info.entry.nr == SYS_clock_nanosleep) {
                struct user_regs_struct registers;

                if (ptrace(PTRACE_GETREGS, tid, NULL, &registers) != 0) {
                    int ptrace_errno = errno;

                    fprintf(stderr, "ptrace getregs tid %ld: %s\n",
                            (long)tid, strerror(ptrace_errno));
                    errno = ptrace_errno;
                    return 0;
                }
                errno = 0;
                if (!session->sample(tid, &registers,
                                     session->sample_context)) {
                    if (errno == 0)
                        errno = ECANCELED;
                    return 0;
                }
            }
        } else if (WSTOPSIG(status) == SIGTRAP && event != 0) {
            if (event == PTRACE_EVENT_CLONE) {
                unsigned long message = 0;
                pid_t new_tid;

                if (ptrace(PTRACE_GETEVENTMSG, tid, NULL, &message) != 0) {
                    int ptrace_errno = errno;

                    fprintf(stderr,
                            "ptrace get clone event tid %ld: %s\n",
                            (long)tid, strerror(ptrace_errno));
                    errno = ptrace_errno;
                    return 0;
                }
                new_tid = (pid_t)message;
                if ((unsigned long)new_tid != message || new_tid <= 0) {
                    fprintf(stderr,
                            "invalid clone tid %lu from tid %ld\n",
                            message, (long)tid);
                    errno = EPROTO;
                    return 0;
                }
                if (add_task(&session->tasks, new_tid, 0, 1) == NULL) {
                    int task_errno = failure_errno();

                    fprintf(stderr,
                            "out of memory tracking cloned tid %ld\n",
                            (long)new_tid);
                    errno = task_errno;
                    return 0;
                }
            }
        } else if (!(was_initial_stop && WSTOPSIG(status) == SIGSTOP)) {
            deliver_signal = WSTOPSIG(status);
        }

        if (!resume_task(tid, deliver_signal))
            return 0;
    }

    if (!session->leader_terminal) {
        errno = EPROTO;
        return 0;
    }
    return 1;
}

static void child_exec(char *const command_argv[]) {
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
        perror("ptrace traceme");
        _exit(126);
    }
    if (raise(SIGSTOP) != 0) {
        perror("raise SIGSTOP");
        _exit(126);
    }
    execvp(command_argv[0], command_argv);
    perror("execvp");
    _exit(127);
}

int verifier_ptrace_run_command(
    char *const command_argv[], verifier_ptrace_sample_fn sample,
    void *sample_context, verifier_ptrace_run_result_t *result) {
    verifier_ptrace_session_t session = {
        .sample = sample,
        .sample_context = sample_context,
    };
    int operation_errno = 0;
    int status = 0;
    int trace_ok;

    if (result != NULL)
        memset(result, 0, sizeof(*result));
    if (command_argv == NULL || command_argv[0] == NULL ||
        sample == NULL || result == NULL) {
        errno = EINVAL;
        return 0;
    }

    fflush(NULL);
    session.leader_tid = fork();
    if (session.leader_tid < 0) {
        operation_errno = failure_errno();
        perror("fork");
        errno = operation_errno;
        return 0;
    }
    if (session.leader_tid == 0)
        child_exec(command_argv);

    if (!wait_for_tracee(session.leader_tid, &status)) {
        operation_errno = failure_errno();
        goto out;
    }
    remember_leader_status(&session, session.leader_tid, status);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
        fprintf(stderr, "tracee did not enter its initial SIGSTOP\n");
        operation_errno = EPROTO;
        if (WIFSTOPPED(status))
            terminate_tracee(&session);
        goto out;
    }
    if (ptrace(PTRACE_SETOPTIONS, session.leader_tid, NULL,
               (void *)(uintptr_t)(unsigned long)
                   VERIFIER_PTRACE_OPTIONS) != 0) {
        operation_errno = failure_errno();
        perror("ptrace setoptions");
        (void)ptrace(PTRACE_KILL, session.leader_tid, NULL, NULL);
        if (wait_for_tracee(session.leader_tid, &status))
            remember_leader_status(&session, session.leader_tid, status);
        goto out;
    }

    result->sampling_started = 1;
    trace_ok = trace_tasks(&session);
    if (!trace_ok)
        operation_errno = failure_errno();
    if (session.tasks.count != 0)
        terminate_trace_group(&session);
    if (!session.leader_terminal) {
        trace_ok = 0;
        if (operation_errno == 0)
            operation_errno = EPROTO;
    }

    result->leader_status = session.leader_status;
    result->leader_status_available = session.leader_terminal;
    free(session.tasks.items);
    errno = trace_ok ? 0 : operation_errno;
    return trace_ok;

out:
    result->leader_status = session.leader_status;
    result->leader_status_available = session.leader_terminal;
    free(session.tasks.items);
    errno = operation_errno != 0 ? operation_errno : EIO;
    return 0;
}
