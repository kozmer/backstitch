#include "synthetic/donors.h"

#include <errno.h>
#include <string.h>

/* order is significant sinbce selection stops at SYNTHETIC_DONOR_TARGET_COUNT. */
static const char *const donor_candidates[] = {
    "waitid",
    "pthread_create",
    "pthread_cancel",
    "pthread_mutex_lock",
    "pthread_cond_wait",
    "pthread_cond_signal",
    "dlopen",
    "dlsym",
    "dlclose",
    "getaddrinfo",
    "freeaddrinfo",
    "getnameinfo",
    "accept",
    "accept4",
    "send",
    "sendto",
    "sendmsg",
    "recv",
    "recvfrom",
    "recvmsg",
    "realloc",
    "read",
};

int synthetic_donors_collect(
    synthetic_donor_query_fn query, void *context,
    uintptr_t return_pcs[SYNTHETIC_PLAN_MAX_DONORS], size_t *count) {
    uintptr_t selected[SYNTHETIC_PLAN_MAX_DONORS] = {0};
    size_t selected_count = 0;

    if (query == NULL || return_pcs == NULL || count == NULL) {
        errno = EINVAL;
        return 0;
    }

    for (size_t i = 0;
         i < sizeof(donor_candidates) / sizeof(donor_candidates[0]) &&
         selected_count < SYNTHETIC_DONOR_TARGET_COUNT;
         i++) {
        uintptr_t return_pc = 0;
        int query_result = query(context, donor_candidates[i], &return_pc);
        int duplicate = 0;

        if (query_result < 0) {
            if (errno == 0)
                errno = EIO;
            return 0;
        }
        if (query_result == 0)
            continue;
        if (query_result != 1 || return_pc == 0) {
            errno = EPROTO;
            return 0;
        }
        for (size_t j = 0; j < selected_count; j++) {
            if (selected[j] == return_pc) {
                duplicate = 1;
                break;
            }
        }
        if (!duplicate)
            selected[selected_count++] = return_pc;
    }

    if (selected_count < SYNTHETIC_DONOR_MIN_COUNT) {
        errno = ENOTSUP;
        return 0;
    }
    memcpy(return_pcs, selected, selected_count * sizeof(selected[0]));
    *count = selected_count;
    return 1;
}

_Static_assert(SYNTHETIC_DONOR_MIN_COUNT <=
                   SYNTHETIC_DONOR_TARGET_COUNT,
               "synthetic donor minimum exceeds target");
_Static_assert(SYNTHETIC_DONOR_TARGET_COUNT <=
                   SYNTHETIC_PLAN_MAX_DONORS,
               "synthetic donor target exceeds plan capacity");
