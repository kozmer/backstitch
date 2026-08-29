#pragma once

/**
 * @file
 * @brief   byte snapshots and checked arithmetic for the unwind resolvers
 * @ingroup backstitch_unwind
 *
 * open and read return 1 on success or 0 with errno set when available.
 * checked arithmetic returns 1 on success or 0 on overflow or underflow,
 * preserving errno and leaving the result unchanged on failure.
 */

#include "unwind/unwind_image.h"

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_unwind
 * @{
 */

/** @brief   cache source
 *
 * the reader and its context are retained; the range array is borrowed only
 * while opening.
 */
typedef struct unwind_image_cache_view {
    uintptr_t metadata_address;
    size_t metadata_size;
    const unwind_executable_range_t *executable_ranges;
    size_t executable_range_count;
    unwind_memory_reader_fn read;
    void *read_context;
} unwind_image_cache_view_t;

/** @brief   owned bytes for one executable range */
typedef struct unwind_cached_executable_range {
    uintptr_t start;
    uintptr_t end;
    unsigned char *bytes;
} unwind_cached_executable_range_t;

/** @brief   owned metadata and executable bytes for one elf image
 *
 * initialize to zero. cached pointers remain valid until destruction.
 * immutable queries may run concurrently; callback reads follow the
 * callback's locking requirements.
 */
typedef struct unwind_image_cache {
    uintptr_t metadata_address;
    unsigned char *metadata;
    size_t metadata_size;
    unwind_cached_executable_range_t *executable;
    size_t executable_count;
    unwind_memory_reader_fn read;
    void *read_context;
} unwind_image_cache_t;

/** @brief   copy metadata and executable ranges into an empty, zeroed cache
 *
 * metadata and executable bytes have separate 64 mib limits. keep input range
 * order without merging. leave `cache` unchanged on failure.
 */
int unwind_image_cache_open(unwind_image_cache_t *cache,
                            const unwind_image_cache_view_t *view);

/** @brief   free and reset the cache, preserving errno
 *
 * NULL, zeroed and already-destroyed caches are accepted.
 */
void unwind_image_cache_destroy(unwind_image_cache_t *cache);

/** @brief   read from the source address space; a NULL reader uses local
 * addresses.
 *
 * a zero-length read succeeds without checking other arguments. nonzero reads
 * require a valid cache and buffer and a nonwrapping address range.
 */
int unwind_image_cache_read(const unwind_image_cache_t *cache,
                            uintptr_t address, void *buffer, size_t size);

/** @brief   test whether an offset range lies within cached metadata
 *
 * an empty range at the end is valid.
 */
int unwind_image_cache_contains_metadata(
    const unwind_image_cache_t *cache, size_t offset, size_t size);

/** @brief   return cached bytes for `[start, end)`, or null
 *
 * the interval must be nonempty and fit in one input range; the first range
 * wins on overlap.
 */
const unsigned char *unwind_image_cache_executable_bytes(
    const unwind_image_cache_t *cache, uintptr_t start, uintptr_t end);

int unwind_image_cache_contains_executable_pc(
    const unwind_image_cache_t *cache, uintptr_t pc);

int unwind_checked_size_add(size_t left, size_t right, size_t *result);

int unwind_checked_size_multiply(size_t left, size_t right,
                                 size_t *result);

int unwind_checked_address_add_unsigned(uintptr_t base, uint64_t offset,
                                        uintptr_t *result);

int unwind_checked_address_add_signed(uintptr_t base, int64_t offset,
                                      uintptr_t *result);

/** @} */
