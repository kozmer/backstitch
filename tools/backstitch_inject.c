#include "cli/options.h"
#include "payload/spoof.h"
#include "remote/remote_inject.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void usage(const char *program) {
    fprintf(stderr,
            "usage: %s (--desync | --synthetic) "
            "(--sframe | --dwarf) <pid> <payload.bin>\n",
            program);
}

int main(int argc, char **argv) {
    remote_inject_result_t result = {0};
    char injection_error[256] = {0};
    spoof_technique_t technique = SPOOF_TECHNIQUE_UNSET;
    spoof_unwind_format_t unwind_format = SPOOF_UNWIND_UNSET;
    pid_t leader_tid;
    int argument = 1;

    while (argument < argc) {
        if (technique == SPOOF_TECHNIQUE_UNSET &&
            backstitch_cli_parse_technique(argv[argument], &technique)) {
            argument++;
            continue;
        }
        if (unwind_format == SPOOF_UNWIND_UNSET &&
            backstitch_cli_parse_unwind_format(argv[argument],
                                               &unwind_format)) {
            argument++;
            continue;
        }
        break;
    }
    if (technique == SPOOF_TECHNIQUE_UNSET ||
        unwind_format == SPOOF_UNWIND_UNSET ||
        argc != argument + 2 ||
        !backstitch_cli_parse_leader_tid(argv[argument], &leader_tid)) {
        usage(argv[0]);
        return 1;
    }
    printf("[+] target   %ld (process leader thread)\n",
           (long)leader_tid);
    printf("[+] technique %s\n", backstitch_cli_technique_name(technique));
    printf("[+] metadata %s\n",
           backstitch_cli_unwind_format_name(unwind_format));
    printf("[+] spoof-image %s\n", argv[argument + 1]);
    printf("[*] call 1   direct nanosleep(2s)\n");
    printf("[*] call 2   %s nanosleep(2s)\n",
           backstitch_cli_technique_name(technique));
    fflush(stdout);

    const remote_inject_request_t request = {
        .leader_tid = leader_tid,
        .image_path = argv[argument + 1],
        .technique = technique,
        .unwind_format = unwind_format,
    };

    if (!remote_inject_spoof(&request, &result, injection_error,
                             sizeof(injection_error))) {
        fprintf(stderr, "remote injection failed: %s%s%s\n",
                injection_error[0] != '\0' ? injection_error
                                           : strerror(errno),
                injection_error[0] != '\0' && errno != 0 ? ": " : "",
                injection_error[0] != '\0' && errno != 0
                    ? strerror(errno)
                    : "");
        return 1;
    }

    if (!spoof_run_completed(&result.config, result.payload_return) ||
        !result.context_restored) {
        fprintf(stderr,
                "remote %s mismatch: return=%#lx phase=%u status=%#x "
                "direct=%ld technique=%ld restored=%s\n",
                backstitch_cli_technique_name(technique),
                (unsigned long)result.payload_return, result.config.phase,
                result.config.status, (long)result.config.direct_result,
                (long)result.config.technique_result,
                result.context_restored ? "yes" : "no");
        return 1;
    }

    printf("[+] spoof-rx   %#lx-%#lx (%zu-byte image; now unmapped)\n",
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
    printf("[+] complete   direct=0 %s=0 restoration=yes\n",
           backstitch_cli_technique_name(technique));
    printf("[+] target resumed after ptrace detach\n");
    return 0;
}
