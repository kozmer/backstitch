#include "unwind/image_cache.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAX_EXECUTABLE_RANGES 64U
#define MAX_CACHED_METADATA_SIZE (64U * 1024U * 1024U)
#define MAX_CACHED_EXECUTABLE_SIZE (64U * 1024U * 1024U)

int unwind_checked_size_add(size_t left, size_t right, size_t *result) {
    if (right > SIZE_MAX - left)
        return 0;
    *result = left + right;
    return 1;
}

int unwind_checked_size_multiply(size_t left, size_t right,
                                 size_t *result) {
    if (left != 0 && right > SIZE_MAX / left)
        return 0;
    *result = left * right;
    return 1;
}

int unwind_checked_address_add_unsigned(uintptr_t base, uint64_t offset,
                                        uintptr_t *result) {
    if (offset > UINTPTR_MAX - base)
        return 0;
    *result = base + (uintptr_t)offset;
    return 1;
}

int unwind_checked_address_add_signed(uintptr_t base, int64_t offset,
                                      uintptr_t *result) {
    uint64_t magnitude;

    if (offset >= 0) {
        return unwind_checked_address_add_unsigned(
            base, (uint64_t)offset, result);
    }

    magnitude = offset == INT64_MIN
                    ? (uint64_t)INT64_MAX + 1U
                    : (uint64_t)-offset;
    if (magnitude > base)
        return 0;
    *result = base - (uintptr_t)magnitude;
    return 1;
}

int unwind_image_cache_read(const unwind_image_cache_t *cache,
                            uintptr_t address, void *buffer, size_t size) {
    if (size == 0)
        return 1;
    if (cache == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (address > UINTPTR_MAX - (size - 1U)) {
        errno = EOVERFLOW;
        return 0;
    }
    if (cache->read != NULL) {
        return cache->read(cache->read_context, address, buffer, size);
    }

    memcpy(buffer, (const void *)address, size);
    return 1;
}

void unwind_image_cache_destroy(unwind_image_cache_t *cache) {
    int saved_errno = errno;

    if (cache == NULL)
        return;
    if (cache->executable != NULL) {
        for (size_t i = 0; i < cache->executable_count; i++)
            free(cache->executable[i].bytes);
    }
    free(cache->executable);
    free(cache->metadata);
    memset(cache, 0, sizeof(*cache));
    errno = saved_errno;
}

int unwind_image_cache_open(unwind_image_cache_t *cache,
                            const unwind_image_cache_view_t *view) {
    unwind_image_cache_t pending = {0};
    size_t executable_bytes = 0;
    int saved_errno;

    if (cache == NULL || view == NULL || view->metadata_address == 0 ||
        view->metadata_size == 0 ||
        view->metadata_size > MAX_CACHED_METADATA_SIZE ||
        view->executable_ranges == NULL ||
        view->executable_range_count == 0 ||
        view->executable_range_count > MAX_EXECUTABLE_RANGES) {
        errno = EINVAL;
        return 0;
    }

    pending.metadata_address = view->metadata_address;
    pending.metadata_size = view->metadata_size;
    pending.executable_count = view->executable_range_count;
    pending.read = view->read;
    pending.read_context = view->read_context;
    pending.metadata = malloc(pending.metadata_size);
    pending.executable = calloc(pending.executable_count,
                                sizeof(*pending.executable));
    if (pending.metadata == NULL || pending.executable == NULL)
        goto failure;
    if (!unwind_image_cache_read(&pending, pending.metadata_address,
                                 pending.metadata,
                                 pending.metadata_size))
        goto failure;

    for (size_t i = 0; i < pending.executable_count; i++) {
        const unwind_executable_range_t *source =
            &view->executable_ranges[i];
        unwind_cached_executable_range_t *destination =
            &pending.executable[i];
        size_t range_size;

        if (source->start >= source->end ||
            source->end - source->start > SIZE_MAX) {
            errno = EINVAL;
            goto failure;
        }
        range_size = (size_t)(source->end - source->start);
        if (!unwind_checked_size_add(executable_bytes, range_size,
                                     &executable_bytes) ||
            executable_bytes > MAX_CACHED_EXECUTABLE_SIZE) {
            errno = EFBIG;
            goto failure;
        }
        destination->start = source->start;
        destination->end = source->end;
        destination->bytes = malloc(range_size);
        if (destination->bytes == NULL ||
            !unwind_image_cache_read(&pending, destination->start,
                                     destination->bytes, range_size))
            goto failure;
    }

    *cache = pending;
    return 1;

failure:
    saved_errno = errno;
    unwind_image_cache_destroy(&pending);
    errno = saved_errno;
    return 0;
}

int unwind_image_cache_contains_metadata(
    const unwind_image_cache_t *cache, size_t offset, size_t size) {
    return cache != NULL && offset <= cache->metadata_size &&
           size <= cache->metadata_size - offset;
}

const unsigned char *unwind_image_cache_executable_bytes(
    const unwind_image_cache_t *cache, uintptr_t start, uintptr_t end) {
    if (cache == NULL || start >= end)
        return NULL;
    for (size_t i = 0; i < cache->executable_count; i++) {
        const unwind_cached_executable_range_t *range =
            &cache->executable[i];

        if (start >= range->start && end <= range->end) {
            return range->bytes + (size_t)(start - range->start);
        }
    }
    return NULL;
}

int unwind_image_cache_contains_executable_pc(
    const unwind_image_cache_t *cache, uintptr_t pc) {
    return pc != UINTPTR_MAX &&
           unwind_image_cache_executable_bytes(cache, pc, pc + 1U) != NULL;
}
