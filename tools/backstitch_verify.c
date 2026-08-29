#include "cli/options.h"
#include "payload/spoof.h"
#include "remote/remote_inject.h"
#include "verify/ptrace_session.h"
#include "verify/stack_observer.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

typedef struct nanosleep_pair {
    stack_observer_result_t results[2];
    verifier_technique_evidence_t evidence[2];
    pid_t tids[2];
    unsigned int count;
    int verbose;
    spoof_technique_t technique;
    stack_observer_profile_t profile;
} nanosleep_pair_t;

static const char *sample_phase_name(const nanosleep_pair_t *pair,
                                     unsigned int index) {
    return index == 0 ? "direct"
                      : backstitch_cli_technique_name(pair->technique);
}

static stack_observer_profile_t observer_profile_for_format(
    spoof_unwind_format_t unwind_format) {
    switch (unwind_format) {
    case SPOOF_UNWIND_SFRAME:
        return STACK_OBSERVER_PROFILE_FP_DWARF_SFRAME;
    case SPOOF_UNWIND_DWARF:
        return STACK_OBSERVER_PROFILE_FP_DWARF;
    case SPOOF_UNWIND_UNSET:
        return STACK_OBSERVER_PROFILE_UNSET;
    }
    return STACK_OBSERVER_PROFILE_UNSET;
}

static const char *observer_profile_description(
    stack_observer_profile_t profile) {
    switch (profile) {
    case STACK_OBSERVER_PROFILE_FP_DWARF:
        return "FP and DWARF/libunwind (SFrame not selected)";
    case STACK_OBSERVER_PROFILE_FP_DWARF_SFRAME:
        return "FP, DWARF/libunwind and SFrame";
    case STACK_OBSERVER_PROFILE_UNSET:
        return "invalid verifier walker profile";
    }
    return "invalid verifier walker profile";
}

static const char *observer_profile_name(stack_observer_profile_t profile) {
    switch (profile) {
    case STACK_OBSERVER_PROFILE_FP_DWARF:
        return "FP+DWARF";
    case STACK_OBSERVER_PROFILE_FP_DWARF_SFRAME:
        return "FP+DWARF+SFrame";
    case STACK_OBSERVER_PROFILE_UNSET:
        return "invalid";
    }
    return "invalid";
}

static void print_usage(const char *program) {
    fprintf(stderr,
            "usage: %s [--verbose] (--desync | --synthetic) "
            "(--sframe | --dwarf) -- "
            "<program> [arguments ...]\n"
            "       %s [--verbose] (--desync | --synthetic) "
            "(--sframe | --dwarf) --pid <pid> <payload.bin>\n",
            program, program);
}

static int record_nanosleep_sample(
    nanosleep_pair_t *pair, pid_t tid, remote_sample_phase_t phase,
    const struct user_regs_struct *registers, const char *scope,
    const verifier_technique_expectation_t *expectation) {
    verifier_technique_expectation_t effective;
    stack_observer_sample_kind_t sample_kind;
    const char *phase_name;
    unsigned int index;
    unsigned int call_number;

    if (pair == NULL || registers == NULL || scope == NULL ||
        expectation == NULL || expectation->technique != pair->technique) {
        errno = EPROTO;
        return 0;
    }
    switch (phase) {
    case REMOTE_SAMPLE_PHASE_DIRECT:
        index = 0;
        call_number = 1;
        sample_kind = STACK_OBSERVER_SAMPLE_DIRECT;
        break;
    case REMOTE_SAMPLE_PHASE_DESYNC:
        if (pair->technique != SPOOF_TECHNIQUE_DESYNC) {
            errno = EPROTO;
            return 0;
        }
        index = 1;
        call_number = 2;
        sample_kind = STACK_OBSERVER_SAMPLE_SELECTED;
        break;
    case REMOTE_SAMPLE_PHASE_SYNTHETIC:
        if (pair->technique != SPOOF_TECHNIQUE_SYNTHETIC) {
            errno = EPROTO;
            return 0;
        }
        index = 1;
        call_number = 2;
        sample_kind = STACK_OBSERVER_SAMPLE_SELECTED;
        break;
    default:
        errno = EPROTO;
        return 0;
    }
    if (call_number != pair->count + 1 ||
        (index == 1 &&
         (pair->tids[0] != tid || !pair->evidence[0].passed))) {
        errno = EPROTO;
        return 0;
    }

    effective = *expectation;
    if (index == 1) {
        if (effective.payload_rx_base == 0 &&
            effective.payload_rx_size == 0) {
            effective.payload_rx_base =
                pair->evidence[0].payload_rx_base;
            effective.payload_rx_size =
                pair->evidence[0].payload_rx_size;
        } else if (effective.payload_rx_base !=
                       pair->evidence[0].payload_rx_base ||
                   effective.payload_rx_size !=
                       pair->evidence[0].payload_rx_size) {
            errno = EPROTO;
            return 0;
        }
        effective.native_stack_base =
            pair->evidence[0].native_stack_base;
        effective.native_stack_size =
            pair->evidence[0].native_stack_size;
    }

    phase_name = sample_phase_name(pair, index);
    pair->tids[index] = tid;
    pair->count = call_number;
    printf("\n%ssyscall %u/2: %s clock_nanosleep entry "
           "(tid=%ld)\n",
           scope, call_number, phase_name, (long)tid);
    pair->results[index] = stack_observer_observe_stopped(
        tid, registers, pair->verbose, phase_name, pair->profile,
        sample_kind, &effective, &pair->evidence[index]);
    fflush(stdout);
    return 1;
}

static int report_nanosleep_pair(const nanosleep_pair_t *pair,
                                 const char *heading) {
    const char *selected_name =
        backstitch_cli_technique_name(pair->technique);
    int direct_ok =
        pair->results[0] == STACK_OBSERVER_RESULT_EXPOSED;
    int selected_ok =
        pair->results[1] == STACK_OBSERVER_RESULT_FILE_BACKED_ONLY;
    int direct_semantic_ok = pair->evidence[0].passed;
    int selected_semantic_ok = pair->evidence[1].passed;
    int count_ok = pair->count == 2;
    int tid_ok = pair->tids[0] != 0 &&
                 pair->tids[0] == pair->tids[1];

    printf("\n%s\n", heading);
    printf("direct stack: %s (%s)\n",
           stack_observer_result_name(pair->results[0]),
           direct_ok ? "passed" : "failed");
    printf("direct checks: %s (%s)\n",
           direct_semantic_ok ? "passed" : "failed",
           pair->evidence[0].reason[0] != '\0'
               ? pair->evidence[0].reason
               : "not sampled");
    printf("%s stack: %s (%s)\n",
           selected_name,
           stack_observer_result_name(pair->results[1]),
           selected_ok ? "passed" : "failed");
    printf("%s checks: %s (%s)\n", selected_name,
           selected_semantic_ok ? "passed" : "failed",
           pair->evidence[1].reason[0] != '\0'
               ? pair->evidence[1].reason
               : "not sampled");
    printf("clock_nanosleep entries: %u (expected 2): %s\n", pair->count,
           count_ok ? "passed" : "failed");
    if (pair->tids[0] != 0 && pair->tids[1] != 0) {
        printf("sample tid: %ld/%ld (expected same thread): %s\n",
               (long)pair->tids[0], (long)pair->tids[1],
               tid_ok ? "passed" : "failed");
    } else {
        puts("sample tid: unavailable (expected same thread): failed");
    }

    return direct_ok && selected_ok && direct_semantic_ok &&
           selected_semantic_ok && count_ok && tid_ok;
}

static int observe_injected_nanosleep(
    const remote_sample_view_t *sample, void *context) {
    nanosleep_pair_t *pair = context;
    verifier_technique_expectation_t expectation;
    struct user_regs_struct registers;

    if (sample == NULL || pair == NULL ||
        sample->technique != pair->technique) {
        errno = EPROTO;
        return 0;
    }
    expectation = (verifier_technique_expectation_t){
        .technique = sample->technique,
        .payload_rx_base = sample->payload_rx_base,
        .payload_rx_size = sample->payload_rx_size,
        .synthetic_workspace_base =
            sample->synthetic_workspace_base,
        .synthetic_workspace_size =
            sample->synthetic_workspace_size,
        .synthetic_plan = sample->synthetic_plan,
    };
    if (ptrace(PTRACE_GETREGS, sample->tid, NULL, &registers) != 0)
        return 0;
    return record_nanosleep_sample(pair, sample->tid, sample->phase,
                                   &registers, "remote ",
                                   &expectation);
}

static int run_injected_observation(pid_t leader_tid,
                                    const char *image_path,
                                    int verbose,
                                    spoof_technique_t technique,
                                    spoof_unwind_format_t unwind_format) {
    nanosleep_pair_t observations = {
        .verbose = verbose,
        .technique = technique,
        .profile = observer_profile_for_format(unwind_format),
    };
    remote_inject_result_t result = {0};
    char injection_error[256] = {0};
    int passed = 0;
    const remote_inject_request_t request = {
        .leader_tid = leader_tid,
        .image_path = image_path,
        .technique = technique,
        .unwind_format = unwind_format,
        .sample = observe_injected_nanosleep,
        .sample_context = &observations,
    };

    printf("[+] target   %ld (process leader thread)\n",
           (long)leader_tid);
    printf("[+] technique %s\n", backstitch_cli_technique_name(technique));
    printf("[+] metadata %s\n",
           backstitch_cli_unwind_format_name(unwind_format));
    printf("[+] spoof-image %s\n", image_path);
    printf("[*] observe  %s at both calls\n",
           observer_profile_description(observations.profile));
    fflush(stdout);

    if (!remote_inject_spoof(&request, &result, injection_error,
                             sizeof(injection_error))) {
        fprintf(stderr, "remote observation failed: %s%s%s\n",
                injection_error[0] != '\0' ? injection_error
                                           : strerror(errno),
                injection_error[0] != '\0' && errno != 0 ? ": " : "",
                injection_error[0] != '\0' && errno != 0
                    ? strerror(errno)
                    : "");
        return 0;
    }

    printf("\n[+] spoof-rx   %#lx-%#lx (%zu-byte image; now unmapped)\n",
           (unsigned long)result.payload_address,
           (unsigned long)(result.payload_address + result.code_size),
           result.payload_size);
    printf("[+] call-ret   %#lx (file-backed libc)\n",
           (unsigned long)result.call_return);
    if (technique == SPOOF_TECHNIQUE_SYNTHETIC) {
        printf("[+] synthetic-rw %#lx-%#lx "
               "(donors=%zu roots=%zu; now unmapped)\n",
               (unsigned long)result.synthetic_workspace,
               (unsigned long)(result.synthetic_workspace +
                               result.synthetic_workspace_size),
               result.synthetic_plan.donor_count,
               result.synthetic_plan.root_count);
        printf("[+] entry-rbp  %#lx (genuine target stack)\n",
               (unsigned long)result.tail_rbp);
    } else {
        printf("[+] tail-rbp   %#lx (genuine target stack)\n",
               (unsigned long)result.tail_rbp);
    }
    printf("[+] restored   %s\n",
           result.context_restored ? "yes" : "no");

    passed = report_nanosleep_pair(&observations,
                                   "expected remote A/B validation") &&
             spoof_run_completed(&result.config, result.payload_return) &&
             result.context_restored;
    printf("verification: %s\n", passed ? "passed" : "failed");

    return passed;
}

static int observe_local_nanosleep(
    pid_t tid, const struct user_regs_struct *registers, void *context) {
    nanosleep_pair_t *pair = context;
    verifier_technique_expectation_t expectation;
    remote_sample_phase_t phase;
    unsigned int call_number;
    int sample_errno;

    if (pair == NULL) {
        errno = EPROTO;
        return 0;
    }
    call_number = pair->count + 1;
    if (pair->count == 0)
        phase = REMOTE_SAMPLE_PHASE_DIRECT;
    else if (pair->count == 1) {
        phase = pair->technique == SPOOF_TECHNIQUE_SYNTHETIC
                    ? REMOTE_SAMPLE_PHASE_SYNTHETIC
                    : REMOTE_SAMPLE_PHASE_DESYNC;
    } else {
        fprintf(stderr, "unexpected clock_nanosleep entry %u\n",
                call_number);
        errno = EPROTO;
        return 0;
    }
    expectation = (verifier_technique_expectation_t){
        .technique = pair->technique,
    };
    if (record_nanosleep_sample(pair, tid, phase, registers, "",
                                &expectation))
        return 1;

    sample_errno = errno;
    fprintf(stderr, "unexpected clock_nanosleep entry %u\n",
            call_number);
    errno = sample_errno;
    return 0;
}

static int tracee_exited_successfully(
    const verifier_ptrace_run_result_t *result) {
    int status;

    if (!result->leader_status_available)
        return 0;
    status = result->leader_status;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return 1;
    if (WIFSIGNALED(status))
        fprintf(stderr, "tracee terminated by signal %d\n",
                WTERMSIG(status));
    else if (WIFEXITED(status))
        fprintf(stderr, "tracee exited with status %d\n",
                WEXITSTATUS(status));
    else
        fprintf(stderr, "tracee did not exit normally\n");
    return 0;
}

static int run_local_observation(char *const command_argv[], int verbose,
                                 stack_observer_profile_t profile,
                                 spoof_technique_t technique) {
    nanosleep_pair_t observations = {
        .verbose = verbose,
        .technique = technique,
        .profile = profile,
    };
    verifier_ptrace_run_result_t result = {0};
    int observations_ok;
    int trace_ok = verifier_ptrace_run_command(
        command_argv, observe_local_nanosleep, &observations, &result);

    if (!result.sampling_started)
        return 0;
    observations_ok = report_nanosleep_pair(
        &observations, "expected A/B validation");
    trace_ok = trace_ok && observations_ok;
    printf("verification: %s\n", trace_ok ? "passed" : "failed");
    if (!tracee_exited_successfully(&result))
        return 0;
    return trace_ok;
}

int main(int argc, char **argv) {
    int argument = 1;
    int verbose = 0;
    int technique_set = 0;
    int format_set = 0;
    spoof_technique_t technique = SPOOF_TECHNIQUE_UNSET;
    spoof_unwind_format_t unwind_format = SPOOF_UNWIND_UNSET;
    stack_observer_profile_t profile;
    pid_t remote_leader_tid;

    while (argc > argument) {
        if (!verbose && strcmp(argv[argument], "--verbose") == 0) {
            verbose = 1;
            argument++;
            continue;
        }
        if (!technique_set &&
            backstitch_cli_parse_technique(argv[argument], &technique)) {
            technique_set = 1;
            argument++;
            continue;
        }
        if (!format_set &&
            backstitch_cli_parse_unwind_format(argv[argument],
                                               &unwind_format)) {
            format_set = 1;
            argument++;
            continue;
        }
        break;
    }
    if (!technique_set || !format_set) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (argc > argument && strcmp(argv[argument], "--pid") == 0) {
        if (argc != argument + 3 ||
            !backstitch_cli_parse_leader_tid(argv[argument + 1],
                                             &remote_leader_tid)) {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
        return run_injected_observation(remote_leader_tid,
                                        argv[argument + 2], verbose,
                                        technique,
                                        unwind_format)
                   ? EXIT_SUCCESS
                   : EXIT_FAILURE;
    }
    if (argc < argument + 2 || strcmp(argv[argument], "--") != 0) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    profile = observer_profile_for_format(unwind_format);
    printf("[+] verifier-profile %s; child controls site metadata\n",
           observer_profile_name(profile));
    printf("[*] observe  %s at both calls\n",
           observer_profile_description(profile));
    return run_local_observation(&argv[argument + 1], verbose, profile,
                                 technique)
               ? EXIT_SUCCESS
               : EXIT_FAILURE;
}
