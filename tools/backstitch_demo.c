#include "cli/options.h"
#include "local/native_tail.h"
#include "local/spoof_runner.h"
#include "local/spoof_sites.h"
#include "payload/spoof.h"
#include "synthetic/donors.h"
#include "synthetic/plan.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct local_donor_query {
    const spoof_sites_t *sites;
} local_donor_query_t;

typedef struct local_synthetic_run {
    const spoof_sites_t *sites;
    uintptr_t donors[SYNTHETIC_PLAN_MAX_DONORS];
    size_t donor_count;
    size_t root_count;
    synthetic_plan_t plan;
    int prepared;
} local_synthetic_run_t;

_Static_assert(SYNTHETIC_PLAN_WORKSPACE_SIZE <=
                   SPOOF_IMAGE_MAX_WORKSPACE_SIZE,
               "Synthetic workspace exceeds local runner limit");

static int donor_lookup_is_skippable(int error) {
    return error == ENOENT || error == ENOTSUP || error == ENOEXEC ||
           error == EOVERFLOW;
}

static int query_local_donor(void *context, const char *name,
                             uintptr_t *return_pc) {
    const local_donor_query_t *query = context;
    spoof_function_extent_t function;
    uintptr_t pc;

    if (query == NULL || query->sites == NULL || name == NULL ||
        return_pc == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (!spoof_sites_find_function(query->sites, name, &function))
        return donor_lookup_is_skippable(errno) ? 0 : -1;
    pc = spoof_sites_find_compatible_pc(query->sites, &function);
    if (pc == 0)
        return 0;
    *return_pc = pc;
    return 1;
}

static int prepare_local_synthetic(spoof_config_t *config, void *workspace,
                                   size_t workspace_size, void *context) {
    local_synthetic_run_t *run = context;
    local_native_tail_snapshot_t tail;
    synthetic_plan_t plan;
    uintptr_t roots[SYNTHETIC_PLAN_MAX_ROOTS];
    uintptr_t workspace_base = (uintptr_t)workspace;
    size_t layout_offset;

    if (config == NULL || workspace == NULL || run == NULL ||
        run->sites == NULL ||
        config->technique != (uint32_t)SPOOF_TECHNIQUE_SYNTHETIC ||
        run->donor_count == 0 ||
        run->donor_count > SYNTHETIC_PLAN_MAX_DONORS) {
        errno = EINVAL;
        return 0;
    }
    if (!local_native_tail_snapshot_find(config->nanosleep_target, &tail))
        return 0;
    if (tail.count == 0 || tail.count > SYNTHETIC_PLAN_MAX_ROOTS) {
        errno = ENOTSUP;
        return 0;
    }
    for (size_t i = 0; i < tail.count; i++) {
        if (i + 1U < tail.count &&
            !spoof_sites_pc_is_compatible(run->sites,
                                          tail.records[i].return_pc)) {
            errno = ENOTSUP;
            return 0;
        }
        roots[i] = tail.records[i].return_pc;
    }
    if (!synthetic_plan_build(&plan, workspace_base, workspace_size,
                              run->donors, run->donor_count, roots,
                              tail.count))
        return 0;
    layout_offset = (size_t)(plan.layout_address - workspace_base);
    if (layout_offset > workspace_size ||
        !synthetic_plan_materialize(
            &plan, (unsigned char *)workspace + layout_offset,
            workspace_size - layout_offset))
        return 0;

    config->synthetic_rsp = plan.synthetic_rsp;
    config->synthetic_rbp = plan.synthetic_rbp;
    run->root_count = tail.count;
    run->plan = plan;
    run->prepared = 1;
    return 1;
}

static void print_usage(const char *program) {
    fprintf(stderr,
            "usage: %s [--thread] (--desync | --synthetic) "
            "(--sframe | --dwarf) <payload.bin>\n",
            program);
}

int main(int argc, char **argv) {
    spoof_config_t config = {0};
    spoof_sites_t sites = SPOOF_SITES_INIT;
    local_synthetic_run_t synthetic = {0};
    char sites_error[256] = {0};
    uintptr_t result = 0;
    const char *image_path = NULL;
    spoof_technique_t technique = SPOOF_TECHNIQUE_UNSET;
    spoof_unwind_format_t unwind_format = SPOOF_UNWIND_UNSET;
    int use_thread = 0;
    int exit_status = 1;

    for (int i = 1; i < argc; i++) {
        spoof_technique_t parsed_technique;

        if (!use_thread && strcmp(argv[i], "--thread") == 0) {
            use_thread = 1;
        } else if (backstitch_cli_parse_technique(argv[i],
                                                  &parsed_technique)) {
            if (technique != SPOOF_TECHNIQUE_UNSET) {
                print_usage(argv[0]);
                return 1;
            }
            technique = parsed_technique;
            continue;
        } else if (unwind_format == SPOOF_UNWIND_UNSET &&
                   backstitch_cli_parse_unwind_format(argv[i],
                                                      &unwind_format)) {
            continue;
        } else if (image_path == NULL && i == argc - 1) {
            image_path = argv[i];
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }
    if (image_path == NULL || technique == SPOOF_TECHNIQUE_UNSET ||
        unwind_format == SPOOF_UNWIND_UNSET) {
        print_usage(argv[0]);
        return 1;
    }
    if (!spoof_sites_open(&sites, unwind_format, sites_error,
                          sizeof(sites_error))) {
        fprintf(stderr, "libc setup failed: %s\n",
                sites_error[0] != '\0' ? sites_error : strerror(errno));
        goto cleanup;
    }
    spoof_config_init(&config, technique, sites.nanosleep_pc,
                      sites.unwind_bridge_pc);
    if (technique == SPOOF_TECHNIQUE_SYNTHETIC) {
        local_donor_query_t query = {.sites = &sites};

        synthetic.sites = &sites;
        if (!synthetic_donors_collect(query_local_donor, &query,
                                      synthetic.donors,
                                      &synthetic.donor_count)) {
            fprintf(stderr, "Synthetic donor discovery failed: %s\n",
                    strerror(errno));
            goto cleanup;
        }
    }

    printf("[+] pid      %ld\n", (long)getpid());
    printf("[+] technique %s\n", backstitch_cli_technique_name(technique));
    printf("[+] metadata %s\n",
           backstitch_cli_unwind_format_name(unwind_format));
    printf("[+] spoof-image %s\n", image_path);
    printf("[+] transport %s\n",
           use_thread ? "new pthread" : "current thread");
    printf("[*] call 1   direct nanosleep(2s)\n");
    printf("[*] call 2   %s nanosleep(2s)\n",
           backstitch_cli_technique_name(technique));
    fflush(stdout);

    if (technique == SPOOF_TECHNIQUE_SYNTHETIC) {
        const spoof_image_run_request_t request = {
            .path = image_path,
            .config = &config,
            .result = &result,
            .workspace_size = SYNTHETIC_PLAN_WORKSPACE_SIZE,
            .prepare = prepare_local_synthetic,
            .prepare_context = &synthetic,
        };
        int run_ok = use_thread ? spoof_image_run_thread_prepared(&request)
                                : spoof_image_run_prepared(&request);

        if (!run_ok) {
            fprintf(stderr, "Synthetic runner failed: %s\n",
                    strerror(errno));
            goto cleanup;
        }
    } else if (!(use_thread
                     ? spoof_image_run_thread(image_path, &config, &result)
                     : spoof_image_run(image_path, &config, &result))) {
        fprintf(stderr, "Desync runner failed: %s\n", strerror(errno));
        goto cleanup;
    }

    if (!spoof_run_completed(&config, result)) {
        fprintf(stderr,
                "%s result mismatch: return=%#lx phase=%u status=%#x "
                "direct=%ld technique=%ld\n",
                backstitch_cli_technique_name(technique),
                (unsigned long)result, config.phase, config.status,
                (long)config.direct_result,
                (long)config.technique_result);
        goto cleanup;
    }

    if (technique == SPOOF_TECHNIQUE_SYNTHETIC) {
        if (!synthetic.prepared) {
            fprintf(stderr, "Synthetic plan was not published\n");
            goto cleanup;
        }
        printf("[+] synthetic-rw %#lx-%#lx "
               "(donors=%zu roots=%zu; now unmapped)\n",
               (unsigned long)synthetic.plan.workspace_base,
               (unsigned long)(synthetic.plan.workspace_base +
                               synthetic.plan.workspace_size),
               synthetic.donor_count, synthetic.root_count);
    }
    printf("[+] complete direct=0 %s=0 restoration=yes\n",
           backstitch_cli_technique_name(technique));
    exit_status = 0;

cleanup:
    spoof_sites_close(&sites);
    return exit_status;
}
