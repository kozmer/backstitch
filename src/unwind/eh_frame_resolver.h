#pragma once

/**
 * @file
 * @brief   gnu eh-frame site resolution for amd64 images
 * @ingroup backstitch_unwind
 *
 * initialize with `EH_FRAME_RESOLVER_INIT`; do not copy an open resolver.
 * queries may run concurrently; open and close require exclusive access. open
 * returns 1 on success or 0 with errno set. optional diagnostics may be empty
 * or truncated. pc queries return zero when no match exists and preserve
 * errno. close accepts NULL or closed resolvers and preserves errno.
 */

#include "unwind/unwind_image.h"

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_unwind
 * @{
 */

/** @brief   eh-frame metadata and executable ranges from one elf image
 *
 * a null reader means the addresses belong to the current process.
 */
typedef struct eh_frame_image_view {
    uintptr_t eh_frame_header_address;
    size_t eh_frame_header_size;
    const unwind_executable_range_t *executable_ranges;
    size_t executable_range_count;
    unwind_memory_reader_fn read;
    void *read_context;
} eh_frame_image_view_t;

#define EH_FRAME_RESOLVER_INIT {.private_state = NULL}

/** @brief   owned cache for one gnu eh-frame image */
typedef struct eh_frame_resolver {
    void *private_state;
} eh_frame_resolver_t;

/** @brief   cache and validate a gnu eh-frame index
 *
 * the view, reader and reader context are borrowed only during this call.
 * reopening fails with EBUSY; other failures leave a closed resolver closed.
 */
int eh_frame_resolver_open(eh_frame_resolver_t *resolver,
                           const eh_frame_image_view_t *view, char *error,
                           size_t error_size);

void eh_frame_resolver_close(eh_frame_resolver_t *resolver);

/** @brief   find a `ret` byte covered by the bridge unwind rule, excluding sites near `target` */
uintptr_t eh_frame_resolver_find_bridge(
    const eh_frame_resolver_t *resolver, uintptr_t target);

/** @brief   find compatible `call *%rax` bytes, excluding sites near `target` or
 * `bridge`.
 *
 * the byte sequence need not be an ordinary instruction boundary.
 */
uintptr_t eh_frame_resolver_find_call_rax(
    const eh_frame_resolver_t *resolver, uintptr_t target,
    uintptr_t bridge);

/** @brief   find a pc in [start, end) with cfa = rbp + 16, saved rbp at cfa - 16
 * and saved rip at cfa - 8.
 *
 * both pc and pc - 1 must have that rule. this establishes metadata coverage,
 * not an instruction boundary.
 */
uintptr_t eh_frame_resolver_find_compatible_frame_pc(
    const eh_frame_resolver_t *resolver, uintptr_t start, uintptr_t end);

/** @} */
