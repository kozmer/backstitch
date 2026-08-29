#pragma once

/**
 * @file
 * @brief   resolve libc sites for local payload execution
 * @ingroup backstitch_core
 *
 * initialize with `SPOOF_SITES_INIT`; do not copy an open resolver. queries
 * may run concurrently, but open and close require exclusive access. open and
 * function lookup return 1 on success or 0 with errno set. optional
 * diagnostics may be empty or truncated. pc queries preserve errno and return
 * zero when no match exists. close accepts NULL or closed objects and
 * preserves errno.
 */

#include "unwind/spoof_unwind.h"

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_core
 * @{
 */

#define SPOOF_SITES_INIT {0}

/** @brief   libc addresses and owned resolver state */
typedef struct spoof_sites {
    uintptr_t nanosleep_pc;
    uintptr_t unwind_bridge_pc;
    void *private_state;
} spoof_sites_t;

/** @brief   validated half-open extent of a function in the loaded libc */
typedef struct spoof_function_extent {
    uintptr_t start;
    uintptr_t end;
} spoof_function_extent_t;

/** @brief   open the loaded libc using the selected metadata format, without
 * fallback.
 *
 * reopening fails with EBUSY; other failures leave a closed resolver closed.
 */
int spoof_sites_open(spoof_sites_t *sites,
                     spoof_unwind_format_t unwind_format, char *error,
                     size_t error_size);

void spoof_sites_close(spoof_sites_t *sites);

/** @brief   find compatible `call *%rax` bytes, excluding sites near `target` or `bridge` */
uintptr_t spoof_sites_find_call_rax(const spoof_sites_t *sites,
                                    uintptr_t target,
                                    uintptr_t bridge);

/** @brief   resolve a defined, nonempty STT_FUNC wholly inside one executable
 * load.
 *
 * the dladdr1 symbol name and address must exactly match the request and
 * dlsym result. reject ifuncs and partial extents. leave `function` unchanged
 * on failure.
 */
int spoof_sites_find_function(const spoof_sites_t *sites, const char *name,
                              spoof_function_extent_t *function);

/** @brief   find a conventional-frame pc with both pc and pc - 1 inside the
 * extent and covered by the selected unwind rule.
 */
uintptr_t spoof_sites_find_compatible_pc(
    const spoof_sites_t *sites, const spoof_function_extent_t *function);

/** @brief   require pc and pc - 1 to belong to this libc and have the selected conventional-frame rule */
int spoof_sites_pc_is_compatible(const spoof_sites_t *sites, uintptr_t pc);

/** @} */
