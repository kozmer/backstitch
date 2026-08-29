#include "unwind/sframe_resolver.h"

#include "core/diagnostic.h"
#include "unwind/image_cache.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MIN_SITE_DISTANCE 0x10000U

#define SFRAME_V3_MAGIC 0xdee2U
#define SFRAME_V3_VERSION 3U
#define SFRAME_V3_AMD64_LITTLE_ENDIAN 3U
#define SFRAME_V3_HEADER_SIZE 28U
#define SFRAME_V3_FDE_SIZE 16U
#define SFRAME_V3_FDE_ATTR_SIZE 5U
#define SFRAME_V3_FLAG_FDE_SORTED 0x01U
#define SFRAME_V3_FLAG_FDE_START_PCREL 0x04U
#define SFRAME_V3_ALL_FLAGS \
    (SFRAME_V3_FLAG_FDE_SORTED | SFRAME_V3_FLAG_FDE_START_PCREL)
#define SFRAME_V3_DEFAULT_FDE 0U
#define SFRAME_V3_PC_INCREMENT 0U
#define SFRAME_V3_CFA_BASE_FP 0U

typedef struct sframe_image {
    unwind_image_cache_t cache;
    size_t header_size;
    size_t fde_offset;
    size_t fre_offset;
    size_t fre_size;
    uint32_t fde_count;
    uint32_t fre_count;
    uint8_t flags;
    int8_t fixed_fp_offset;
    int8_t fixed_ra_offset;
} sframe_image_t;

typedef struct sframe_function {
    uintptr_t start;
    uintptr_t end;
    size_t rows_offset;
    uint16_t row_count;
    uint8_t row_address_size;
} sframe_function_t;

typedef struct sframe_row {
    uint32_t start_offset;
    size_t next_offset;
    int compatible;
} sframe_row_t;

typedef int (*range_visitor_t)(const sframe_image_t *image,
                               uintptr_t start, uintptr_t end,
                               void *context);

typedef struct compatible_pc_search {
    uintptr_t start;
    uintptr_t end;
    uintptr_t run_start;
    uintptr_t run_end;
    uintptr_t result;
    int have_run;
} compatible_pc_search_t;

static uint16_t read_u16(const unsigned char *bytes) {
    uint16_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static uint32_t read_u32(const unsigned char *bytes) {
    uint32_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static int64_t read_i64(const unsigned char *bytes) {
    int64_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static int32_t read_signed_word(const unsigned char *bytes, size_t size) {
    if (size == 1) {
        int8_t value;

        memcpy(&value, bytes, sizeof(value));
        return value;
    }
    if (size == 2) {
        int16_t value;

        memcpy(&value, bytes, sizeof(value));
        return value;
    }

    int32_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static void free_image(sframe_image_t *image) {
    if (image == NULL)
        return;
    unwind_image_cache_destroy(&image->cache);
    free(image);
}

static int cache_image(const sframe_image_view_t *view,
                       sframe_image_t **result) {
    const unwind_image_cache_view_t cache_view = {
        .metadata_address = view->sframe_address,
        .metadata_size = view->sframe_size,
        .executable_ranges = view->executable_ranges,
        .executable_range_count = view->executable_range_count,
        .read = view->read,
        .read_context = view->read_context,
    };
    sframe_image_t *image;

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

static int parse_sframe_header(sframe_image_t *image) {
    const unsigned char *header = image->cache.metadata;
    size_t fde_size;
    size_t fde_end;
    size_t fre_end;

    if (header == NULL ||
        image->cache.metadata_size < SFRAME_V3_HEADER_SIZE ||
        read_u16(header) != SFRAME_V3_MAGIC ||
        header[2] != SFRAME_V3_VERSION ||
        header[4] != SFRAME_V3_AMD64_LITTLE_ENDIAN ||
        (header[3] & ~SFRAME_V3_ALL_FLAGS) != 0)
        return 0;

    image->flags = header[3];
    image->fixed_fp_offset = (int8_t)header[5];
    image->fixed_ra_offset = (int8_t)header[6];
    image->fde_count = read_u32(header + 8);
    image->fre_count = read_u32(header + 12);
    image->fre_size = read_u32(header + 16);

    if (!unwind_checked_size_add(SFRAME_V3_HEADER_SIZE, header[7],
                                 &image->header_size) ||
        !unwind_checked_size_add(image->header_size,
                                 read_u32(header + 20),
                                 &image->fde_offset) ||
        !unwind_checked_size_add(image->header_size,
                                 read_u32(header + 24),
                                 &image->fre_offset) ||
        !unwind_checked_size_multiply(image->fde_count,
                                      SFRAME_V3_FDE_SIZE, &fde_size) ||
        !unwind_checked_size_add(image->fde_offset, fde_size,
                                 &fde_end) ||
        !unwind_checked_size_add(image->fre_offset, image->fre_size,
                                 &fre_end) ||
        image->fde_count == 0 || image->fre_count == 0 ||
        image->fixed_ra_offset != -8 ||
        !unwind_image_cache_contains_metadata(&image->cache,
                                              image->fde_offset,
                                              fde_size) ||
        !unwind_image_cache_contains_metadata(&image->cache,
                                              image->fre_offset,
                                              image->fre_size) ||
        fde_end > image->fre_offset ||
        fre_end > image->cache.metadata_size)
        return 0;

    return 1;
}

static int load_function(const sframe_image_t *image, uint32_t index,
                         sframe_function_t *function) {
    const unsigned char *record;
    const unsigned char *attribute;
    size_t record_offset;
    size_t attribute_offset;
    size_t rows_offset;
    uintptr_t start_base;
    uintptr_t start;
    uint32_t function_size;
    uint32_t function_fre_offset;
    uint8_t info;
    uint8_t info2;
    uint8_t fre_type;

    if (index >= image->fde_count ||
        !unwind_checked_size_multiply(index, SFRAME_V3_FDE_SIZE,
                                      &record_offset) ||
        !unwind_checked_size_add(image->fde_offset, record_offset,
                                 &record_offset) ||
        !unwind_image_cache_contains_metadata(
            &image->cache, record_offset, SFRAME_V3_FDE_SIZE))
        return 0;

    record = image->cache.metadata + record_offset;
    function_size = read_u32(record + 8);
    function_fre_offset = read_u32(record + 12);
    if (!unwind_checked_size_add(image->fre_offset, function_fre_offset,
                                 &attribute_offset) ||
        attribute_offset < image->fre_offset ||
        attribute_offset > image->fre_offset + image->fre_size ||
        SFRAME_V3_FDE_ATTR_SIZE >
            image->fre_offset + image->fre_size - attribute_offset ||
        !unwind_checked_size_add(attribute_offset,
                                 SFRAME_V3_FDE_ATTR_SIZE,
                                 &rows_offset))
        return 0;

    attribute = image->cache.metadata + attribute_offset;
    info = attribute[2];
    info2 = attribute[3];
    fre_type = info & 0x0fU;

    if (function_size == 0 || read_u16(attribute) == 0 ||
        read_u16(attribute) > image->fre_count || fre_type > 2U ||
        ((info >> 4) & 1U) != SFRAME_V3_PC_INCREMENT ||
        (info & 0xe0U) != 0 ||
        (info2 & 0x1fU) != SFRAME_V3_DEFAULT_FDE ||
        (info2 & 0xe0U) != 0)
        return 0;

    if ((image->flags & SFRAME_V3_FLAG_FDE_START_PCREL) != 0) {
        if (record_offset >
            UINTPTR_MAX - image->cache.metadata_address)
            return 0;
        start_base = image->cache.metadata_address + record_offset;
    } else {
        if (image->fde_offset >
            UINTPTR_MAX - image->cache.metadata_address)
            return 0;
        start_base = image->cache.metadata_address + image->fde_offset;
    }
    if (!unwind_checked_address_add_signed(start_base, read_i64(record),
                                           &start) ||
        function_size > UINTPTR_MAX - start ||
        unwind_image_cache_executable_bytes(
            &image->cache, start, start + function_size) == NULL)
        return 0;

    *function = (sframe_function_t){
        .start = start,
        .end = start + function_size,
        .rows_offset = rows_offset,
        .row_count = read_u16(attribute),
        .row_address_size = (uint8_t)(1U << fre_type),
    };
    return 1;
}

static int load_row(const sframe_image_t *image,
                    const sframe_function_t *function, size_t offset,
                    sframe_row_t *row) {
    const unsigned char *bytes;
    const unsigned char *data;
    size_t fre_end = image->fre_offset + image->fre_size;
    size_t row_header_size = (size_t)function->row_address_size + 1U;
    size_t row_size;
    size_t data_size;
    size_t data_count;
    size_t required_count;
    size_t fp_index;
    uint8_t info;
    int32_t cfa_offset;
    int32_t fp_offset;

    if (offset < image->fre_offset || offset > fre_end ||
        row_header_size > fre_end - offset)
        return 0;
    bytes = image->cache.metadata + offset;
    if (function->row_address_size == 1)
        row->start_offset = bytes[0];
    else if (function->row_address_size == 2)
        row->start_offset = read_u16(bytes);
    else
        row->start_offset = read_u32(bytes);

    info = bytes[function->row_address_size];
    data_count = (info >> 1) & 0x0fU;
    if (((info >> 5) & 0x03U) == 3U)
        return 0;
    data_size = (size_t)1U << ((info >> 5) & 0x03U);
    if (!unwind_checked_size_multiply(data_count, data_size, &row_size) ||
        !unwind_checked_size_add(row_header_size, row_size, &row_size) ||
        row_size > fre_end - offset ||
        !unwind_checked_size_add(offset, row_size, &row->next_offset))
        return 0;

    row->compatible = 0;
    if (data_count == 0 || (info & 0x80U) != 0 ||
        (info & 1U) != SFRAME_V3_CFA_BASE_FP)
        return 1;

    data = bytes + row_header_size;
    cfa_offset = read_signed_word(data, data_size);
    required_count = 1;
    if (image->fixed_fp_offset != 0) {
        fp_offset = image->fixed_fp_offset;
    } else {
        fp_index = required_count++;
        if (data_count < required_count)
            return 1;
        fp_offset = read_signed_word(data + fp_index * data_size,
                                     data_size);
    }

    row->compatible = data_count == required_count && cfa_offset == 16 &&
                      fp_offset == -16;
    return 1;
}

static int visit_compatible_ranges(const sframe_image_t *image,
                                   range_visitor_t visitor,
                                   void *context) {
    for (uint32_t i = 0; i < image->fde_count; i++) {
        sframe_function_t function;
        sframe_row_t previous;
        size_t cursor;
        int have_previous = 0;

        if (!load_function(image, i, &function))
            continue;
        cursor = function.rows_offset;
        for (uint16_t row_index = 0; row_index < function.row_count;
             row_index++) {
            sframe_row_t current;

            if (!load_row(image, &function, cursor, &current) ||
                current.start_offset >= function.end - function.start ||
                (have_previous &&
                 current.start_offset <= previous.start_offset)) {
                have_previous = 0;
                break;
            }
            if (have_previous && previous.compatible &&
                visitor(image, function.start + previous.start_offset,
                        function.start + current.start_offset, context))
                return 1;
            previous = current;
            cursor = current.next_offset;
            have_previous = 1;
        }
        if (have_previous && previous.compatible &&
            visitor(image, function.start + previous.start_offset,
                    function.end, context))
            return 1;
    }
    return 0;
}

static int sites_are_separated(uintptr_t left, uintptr_t right) {
    return left >= right ? left - right >= MIN_SITE_DISTANCE
                         : right - left >= MIN_SITE_DISTANCE;
}

static int search_compatible_pc_range(compatible_pc_search_t *search,
                                      uintptr_t start, uintptr_t end) {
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

    search->result = candidate;
    return 1;
}

static int find_compatible_frame_pc_in_range(
    const sframe_image_t *image, uintptr_t start, uintptr_t end,
    void *context) {
    (void)image;
    return search_compatible_pc_range(context, start, end);
}

typedef struct bridge_search {
    uintptr_t target;
    uintptr_t result;
} bridge_search_t;

static int find_bridge_in_range(const sframe_image_t *image,
                                uintptr_t start, uintptr_t end,
                                void *context) {
    bridge_search_t *search = context;
    const unsigned char *bytes;
    size_t size;

    if (end - start < 2U)
        return 0;
    bytes = unwind_image_cache_executable_bytes(&image->cache, start, end);
    if (bytes == NULL)
        return 0;
    size = (size_t)(end - start);
    for (size_t offset = 1; offset < size; offset++) {
        uintptr_t pc = start + offset;

        if (bytes[offset] == 0xc3 &&
            sites_are_separated(pc, search->target)) {
            search->result = pc;
            return 1;
        }
    }
    return 0;
}

typedef struct call_search {
    uintptr_t target;
    uintptr_t bridge;
    uintptr_t result;
} call_search_t;

static int find_call_rax_in_range(const sframe_image_t *image,
                                  uintptr_t start, uintptr_t end,
                                  void *context) {
    call_search_t *search = context;
    const unsigned char *bytes;
    size_t size;

    if (end - start < 3U)
        return 0;
    bytes = unwind_image_cache_executable_bytes(&image->cache, start, end);
    if (bytes == NULL)
        return 0;
    size = (size_t)(end - start);
    for (size_t offset = 0; offset <= size - 3U; offset++) {
        uintptr_t pc = start + offset;

        if (bytes[offset] == 0xff && bytes[offset + 1U] == 0xd0 &&
            sites_are_separated(pc, search->target) &&
            sites_are_separated(pc, search->bridge)) {
            search->result = pc;
            return 1;
        }
    }
    return 0;
}

int sframe_resolver_open(sframe_resolver_t *resolver,
                         const sframe_image_view_t *view, char *error,
                         size_t error_size) {
    sframe_image_t *image = NULL;
    int saved_errno;

    if (resolver == NULL || view == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (resolver->private_state != NULL) {
        errno = EBUSY;
        backstitch_diagnostic_set(error, error_size,
                                  "SFrame resolver is already open");
        return 0;
    }
    backstitch_diagnostic_clear(error, error_size);

    if (!cache_image(view, &image)) {
        saved_errno = errno != 0 ? errno : EIO;
        backstitch_diagnostic_set(
            error, error_size,
            "cannot read the SFrame image and executable ranges");
        errno = saved_errno;
        return 0;
    }
    if (!parse_sframe_header(image)) {
        free_image(image);
        errno = ENOTSUP;
        backstitch_diagnostic_set(
            error, error_size,
            "image has no supported AMD64 SFrame v3 metadata");
        return 0;
    }
    resolver->private_state = image;
    return 1;
}

void sframe_resolver_close(sframe_resolver_t *resolver) {
    int saved_errno;

    if (resolver == NULL)
        return;
    saved_errno = errno;
    free_image(resolver->private_state);
    resolver->private_state = NULL;
    errno = saved_errno;
}

uintptr_t sframe_resolver_find_bridge(const sframe_resolver_t *resolver,
                                      uintptr_t target) {
    const sframe_image_t *image;
    bridge_search_t search;

    if (resolver == NULL || resolver->private_state == NULL)
        return 0;
    image = resolver->private_state;
    if (!unwind_image_cache_contains_executable_pc(&image->cache, target))
        return 0;
    search = (bridge_search_t){.target = target};
    (void)visit_compatible_ranges(image, find_bridge_in_range, &search);
    return search.result;
}

uintptr_t sframe_resolver_find_call_rax(
    const sframe_resolver_t *resolver, uintptr_t target, uintptr_t bridge) {
    const sframe_image_t *image;
    const unsigned char *bridge_byte;
    call_search_t search;

    if (resolver == NULL || resolver->private_state == NULL)
        return 0;
    image = resolver->private_state;
    if (bridge == UINTPTR_MAX)
        return 0;
    bridge_byte = unwind_image_cache_executable_bytes(
        &image->cache, bridge, bridge + 1U);
    if (!unwind_image_cache_contains_executable_pc(&image->cache, target) ||
        bridge_byte == NULL ||
        *bridge_byte != 0xc3)
        return 0;
    search = (call_search_t){
        .target = target,
        .bridge = bridge,
    };
    (void)visit_compatible_ranges(image, find_call_rax_in_range, &search);
    return search.result;
}

uintptr_t sframe_resolver_find_compatible_frame_pc(
    const sframe_resolver_t *resolver, uintptr_t start, uintptr_t end) {
    const sframe_image_t *image;
    compatible_pc_search_t search;

    if (resolver == NULL || resolver->private_state == NULL || start >= end)
        return 0;
    image = resolver->private_state;
    search = (compatible_pc_search_t){
        .start = start,
        .end = end,
    };
    (void)visit_compatible_ranges(
        image, find_compatible_frame_pc_in_range, &search);
    return search.result;
}
