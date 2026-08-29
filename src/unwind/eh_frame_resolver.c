#include "unwind/eh_frame_resolver.h"

#include "core/diagnostic.h"
#include "unwind/eh_frame_internal.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

#define MIN_SITE_DISTANCE 0x10000U

typedef struct compatible_pc_search {
    uintptr_t start;
    uintptr_t end;
    uintptr_t run_start;
    uintptr_t run_end;
    int have_run;
} compatible_pc_search_t;

static void free_image(eh_frame_image_t *image) {
    if (image == NULL)
        return;
    free(image->table);
    free(image->compatible);
    free(image->cies);
    unwind_image_cache_destroy(&image->cache);
    free(image);
}

static int cache_image(const eh_frame_image_view_t *view,
                       eh_frame_image_t **result) {
    const unwind_image_cache_view_t cache_view = {
        .metadata_address = view->eh_frame_header_address,
        .metadata_size = view->eh_frame_header_size,
        .executable_ranges = view->executable_ranges,
        .executable_range_count = view->executable_range_count,
        .read = view->read,
        .read_context = view->read_context,
    };
    eh_frame_image_t *image;

    if (view->eh_frame_header_size < 4) {
        errno = EINVAL;
        return 0;
    }
    image = calloc(1, sizeof(*image));
    if (image == NULL)
        return 0;
    if (!unwind_image_cache_open(&image->cache, &cache_view))
        goto failure;

    *result = image;
    return 1;

failure:
    free_image(image);
    return 0;
}

static int sites_are_separated(uintptr_t left, uintptr_t right) {
    return left >= right ? left - right >= MIN_SITE_DISTANCE
                         : right - left >= MIN_SITE_DISTANCE;
}

static uintptr_t search_compatible_pc_range(
    compatible_pc_search_t *search, uintptr_t start, uintptr_t end) {
    uintptr_t candidate;

    if (start >= end)
        return 0;
    if (!search->have_run || start > search->run_end ||
        end < search->run_start) {
        search->run_start = start;
        search->run_end = end;
        search->have_run = 1;
    } else {
        if (start < search->run_start)
            search->run_start = start;
        if (end > search->run_end)
            search->run_end = end;
    }

    candidate = search->start > search->run_start
                    ? search->start
                    : search->run_start;
    if (candidate == search->run_start) {
        if (search->run_end - search->run_start < 2U)
            return 0;
        candidate++;
    }
    if (candidate >= search->end || candidate >= search->run_end)
        return 0;
    return candidate;
}

int eh_frame_resolver_open(eh_frame_resolver_t *resolver,
                           const eh_frame_image_view_t *view, char *error,
                           size_t error_size) {
    eh_frame_image_t *image = NULL;
    eh_frame_parse_result_t parse_result;
    int saved_errno;

    if (resolver == NULL || view == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (resolver->private_state != NULL) {
        errno = EBUSY;
        backstitch_diagnostic_set(error, error_size,
                                  "EH-frame resolver is already open");
        return 0;
    }
    backstitch_diagnostic_clear(error, error_size);

    if (!cache_image(view, &image)) {
        saved_errno = errno != 0 ? errno : EIO;
        backstitch_diagnostic_set(
            error, error_size,
            "cannot read the EH-frame header and executable ranges");
        errno = saved_errno;
        return 0;
    }
    errno = 0;
    parse_result = eh_frame_parse_image(image);
    if (parse_result == EH_FRAME_PARSE_HEADER_FAILURE) {
        saved_errno = errno;
        free_image(image);
        errno = saved_errno != 0 ? saved_errno : ENOTSUP;
        backstitch_diagnostic_set(
            error, error_size,
            "image has no supported AMD64 GNU EH-frame index");
        return 0;
    }
    if (parse_result == EH_FRAME_PARSE_RECORD_FAILURE) {
        saved_errno = errno != 0 ? errno : EIO;
        free_image(image);
        backstitch_diagnostic_set(error, error_size,
                                  "cannot read the indexed EH-frame records");
        errno = saved_errno;
        return 0;
    }
    resolver->private_state = image;
    return 1;
}

void eh_frame_resolver_close(eh_frame_resolver_t *resolver) {
    int saved_errno;

    if (resolver == NULL)
        return;
    saved_errno = errno;
    free_image(resolver->private_state);
    resolver->private_state = NULL;
    errno = saved_errno;
}

uintptr_t eh_frame_resolver_find_bridge(
    const eh_frame_resolver_t *resolver, uintptr_t target) {
    const eh_frame_image_t *image;

    if (resolver == NULL || resolver->private_state == NULL)
        return 0;
    image = resolver->private_state;
    if (!unwind_image_cache_contains_executable_pc(&image->cache, target))
        return 0;

    for (size_t i = 0; i < image->compatible_count; i++) {
        const compatible_range_t *range = &image->compatible[i];
        const unsigned char *bytes;
        size_t size;

        if (range->end - range->start < 2U)
            continue;
        bytes = unwind_image_cache_executable_bytes(
            &image->cache, range->start, range->end);
        if (bytes == NULL)
            continue;
        size = (size_t)(range->end - range->start);
        for (size_t offset = 1; offset < size; offset++) {
            uintptr_t pc = range->start + offset;

            if (bytes[offset] == 0xc3 &&
                sites_are_separated(pc, target))
                return pc;
        }
    }
    return 0;
}

uintptr_t eh_frame_resolver_find_call_rax(
    const eh_frame_resolver_t *resolver, uintptr_t target,
    uintptr_t bridge) {
    const eh_frame_image_t *image;
    const unsigned char *bridge_byte;

    if (resolver == NULL || resolver->private_state == NULL)
        return 0;
    image = resolver->private_state;
    if (bridge == UINTPTR_MAX)
        return 0;
    bridge_byte = unwind_image_cache_executable_bytes(
        &image->cache, bridge, bridge + 1U);
    if (!unwind_image_cache_contains_executable_pc(&image->cache, target) ||
        bridge_byte == NULL || *bridge_byte != 0xc3)
        return 0;

    for (size_t i = 0; i < image->compatible_count; i++) {
        const compatible_range_t *range = &image->compatible[i];
        const unsigned char *bytes;
        size_t size;

        if (range->end - range->start < 3U)
            continue;
        bytes = unwind_image_cache_executable_bytes(
            &image->cache, range->start, range->end);
        if (bytes == NULL)
            continue;
        size = (size_t)(range->end - range->start);
        for (size_t offset = 0; offset <= size - 3U; offset++) {
            uintptr_t pc = range->start + offset;

            if (bytes[offset] == 0xff && bytes[offset + 1U] == 0xd0 &&
                sites_are_separated(pc, target) &&
                sites_are_separated(pc, bridge))
                return pc;
        }
    }
    return 0;
}

uintptr_t eh_frame_resolver_find_compatible_frame_pc(
    const eh_frame_resolver_t *resolver, uintptr_t start, uintptr_t end) {
    const eh_frame_image_t *image;
    compatible_pc_search_t search;

    if (resolver == NULL || resolver->private_state == NULL || start >= end)
        return 0;
    image = resolver->private_state;
    search = (compatible_pc_search_t){
        .start = start,
        .end = end,
    };
    for (size_t i = 0; i < image->compatible_count; i++) {
        const compatible_range_t *range = &image->compatible[i];
        uintptr_t result = search_compatible_pc_range(
            &search, range->start, range->end);

        if (result != 0)
            return result;
    }
    return 0;
}
