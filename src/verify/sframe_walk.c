#include "verify/sframe_walk.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sframe-api.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/user.h>
#include <unistd.h>

#define SFRAME_REASON_SIZE 256

typedef struct sframe_image {
    process_file_id_t file;
    char path[PATH_MAX];
    void *file_data;
    size_t file_size;
    uintptr_t load_bias;
    uintptr_t section_address;
    sframe_decoder_ctx *decoder;
    int valid;
    char error[SFRAME_REASON_SIZE];
} sframe_image_t;

typedef struct image_table {
    sframe_image_t *items;
    size_t count;
    size_t capacity;
} image_table_t;

typedef struct sframe_walk_context {
    const process_maps_t *mappings;
    image_table_t images;
    verifier_sframe_read_u64_fn *read_u64;
    void *read_context;
} sframe_walk_context_t;

typedef struct sframe_rule {
    uint8_t base_register;
    int32_t cfa_offset;
    int fp_tracked;
    int32_t fp_offset;
    int ra_undefined;
    int32_t ra_offset;
} sframe_rule_t;

static int add_signed_offset(uint64_t base, int32_t offset,
                             uint64_t *result) {
    if (offset < 0) {
        uint64_t magnitude = (uint64_t)(-(int64_t)offset);

        if (base < magnitude)
            return 0;
        *result = base - magnitude;
    } else {
        if (base > UINT64_MAX - (uint32_t)offset)
            return 0;
        *result = base + (uint32_t)offset;
    }
    return 1;
}

static int range_in_file(size_t file_size, uint64_t offset, uint64_t size) {
    return offset <= file_size && size <= (uint64_t)file_size - offset;
}

static uint64_t align_down_u64(uint64_t value, uint64_t alignment) {
    return value & ~(alignment - 1);
}

static int reserve_images(image_table_t *table) {
    size_t capacity;
    sframe_image_t *items;

    if (table->count < table->capacity)
        return 1;

    if (table->capacity > SIZE_MAX / 2) {
        errno = EOVERFLOW;
        return 0;
    }
    capacity = table->capacity == 0 ? 8 : table->capacity * 2;
    if (capacity > SIZE_MAX / sizeof(*table->items)) {
        errno = EOVERFLOW;
        return 0;
    }
    items = realloc(table->items, capacity * sizeof(*table->items));
    if (items == NULL)
        return 0;

    table->items = items;
    table->capacity = capacity;
    return 1;
}

static int image_matches_mapping(const sframe_image_t *image,
                                 const process_mapping_t *mapping) {
    return process_mapping_matches_file_id(mapping, &image->file) &&
           strcmp(image->path, mapping->path) == 0;
}

static int candidate_contains_pc(uintptr_t load_bias, uint64_t pc,
                                 const Elf64_Phdr *headers,
                                 size_t header_count) {
    for (size_t i = 0; i < header_count; i++) {
        const Elf64_Phdr *header = &headers[i];
        uint64_t start;
        uint64_t end;

        if (header->p_type != PT_LOAD || (header->p_flags & PF_X) == 0 ||
            header->p_vaddr > UINTPTR_MAX - load_bias)
            continue;
        start = load_bias + header->p_vaddr;
        if (header->p_memsz > UINT64_MAX - start)
            continue;
        end = start + header->p_memsz;
        if (pc >= start && pc < end)
            return 1;
    }
    return 0;
}

static int determine_load_bias(const sframe_walk_context_t *context,
                               const process_mapping_t *wanted,
                               const Elf64_Phdr *headers,
                               size_t header_count, uint64_t lookup_pc,
                               uintptr_t *load_bias) {
    long page_size_long = sysconf(_SC_PAGESIZE);
    uint64_t page_size = page_size_long > 0 ? (uint64_t)page_size_long : 4096;

    if ((page_size & (page_size - 1)) != 0)
        return 0;

    for (size_t map_index = 0; map_index < context->mappings->count;
         map_index++) {
        const process_mapping_t *mapping =
            &context->mappings->entries[map_index];

        if (!process_mappings_same_file_and_path(wanted, mapping))
            continue;
        for (size_t header_index = 0; header_index < header_count;
             header_index++) {
            const Elf64_Phdr *header = &headers[header_index];
            uint64_t file_page;
            uint64_t virtual_page;
            uint64_t segment_bytes;
            uint64_t delta;
            uint64_t relative;
            uintptr_t candidate;

            if (header->p_type != PT_LOAD)
                continue;
            file_page = align_down_u64(header->p_offset, page_size);
            virtual_page = align_down_u64(header->p_vaddr, page_size);
            if (header->p_offset - file_page >
                UINT64_MAX - header->p_filesz)
                continue;
            segment_bytes = header->p_offset - file_page + header->p_filesz;
            if (mapping->file_offset < file_page)
                continue;
            delta = mapping->file_offset - file_page;
            if (delta >= segment_bytes || virtual_page > UINT64_MAX - delta)
                continue;
            relative = virtual_page + delta;
            if (mapping->start < relative)
                continue;
            candidate = mapping->start - relative;
            if (candidate_contains_pc(candidate, lookup_pc, headers,
                                      header_count)) {
                *load_bias = candidate;
                return 1;
            }
        }
    }
    return 0;
}

static void set_image_error(sframe_image_t *image, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static void set_image_error(sframe_image_t *image, const char *format, ...) {
    va_list arguments;

    image->valid = 0;
    va_start(arguments, format);
    vsnprintf(image->error, sizeof(image->error), format, arguments);
    va_end(arguments);
}

static void load_sframe_image(sframe_walk_context_t *context,
                              const process_mapping_t *mapping,
                              uint64_t lookup_pc, sframe_image_t *image) {
    struct stat status;
    const Elf64_Ehdr *elf_header;
    const Elf64_Phdr *headers;
    const Elf64_Phdr *sframe_segment = NULL;
    uint64_t headers_size;
    int error = 0;
    int descriptor;

    image->file = mapping->file;
    snprintf(image->path, sizeof(image->path), "%s", mapping->path);

    descriptor = open(mapping->path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        set_image_error(image, "cannot open %s: %s", mapping->path,
                        strerror(errno));
        return;
    }
    if (fstat(descriptor, &status) != 0 || status.st_size <= 0) {
        set_image_error(image, "cannot stat %s: %s", mapping->path,
                        strerror(errno));
        close(descriptor);
        return;
    }
    /*
     * mapping groups use both device and inode. the pathname reopen is checked
     * against the recorded inode before its bytes are trusted.
     */
    if ((uint64_t)status.st_ino != mapping->file.inode) {
        set_image_error(image, "%s no longer matches the mapped ELF identity",
                        mapping->path);
        close(descriptor);
        return;
    }
    image->file_size = (size_t)status.st_size;
    image->file_data = mmap(NULL, image->file_size, PROT_READ, MAP_PRIVATE,
                            descriptor, 0);
    close(descriptor);
    if (image->file_data == MAP_FAILED) {
        image->file_data = NULL;
        set_image_error(image, "cannot map %s: %s", mapping->path,
                        strerror(errno));
        return;
    }

    if (!range_in_file(image->file_size, 0, sizeof(Elf64_Ehdr))) {
        set_image_error(image, "%s has a truncated ELF header", mapping->path);
        return;
    }
    elf_header = image->file_data;
    if (memcmp(elf_header->e_ident, ELFMAG, SELFMAG) != 0 ||
        elf_header->e_ident[EI_CLASS] != ELFCLASS64 ||
        elf_header->e_ident[EI_DATA] != ELFDATA2LSB ||
        elf_header->e_machine != EM_X86_64 ||
        elf_header->e_phentsize != sizeof(Elf64_Phdr) ||
        elf_header->e_phnum == PN_XNUM) {
        set_image_error(image, "%s is not a supported AMD64 ELF image",
                        mapping->path);
        return;
    }
    headers_size = (uint64_t)elf_header->e_phnum * sizeof(Elf64_Phdr);
    if (!range_in_file(image->file_size, elf_header->e_phoff, headers_size)) {
        set_image_error(image, "%s has truncated program headers",
                        mapping->path);
        return;
    }
    headers = (const Elf64_Phdr *)((const unsigned char *)image->file_data +
                                   elf_header->e_phoff);

    if (!determine_load_bias(context, mapping, headers, elf_header->e_phnum,
                             lookup_pc, &image->load_bias)) {
        set_image_error(image, "cannot determine load bias for %s",
                        mapping->path);
        return;
    }
    for (size_t i = 0; i < elf_header->e_phnum; i++) {
        if (headers[i].p_type == PT_GNU_SFRAME) {
            sframe_segment = &headers[i];
            break;
        }
    }
    if (sframe_segment == NULL || sframe_segment->p_filesz == 0) {
        set_image_error(image, "%s has no PT_GNU_SFRAME", mapping->path);
        return;
    }
    if (!range_in_file(image->file_size, sframe_segment->p_offset,
                       sframe_segment->p_filesz) ||
        sframe_segment->p_vaddr > UINTPTR_MAX - image->load_bias) {
        set_image_error(image, "%s has an invalid PT_GNU_SFRAME",
                        mapping->path);
        return;
    }

    image->section_address = image->load_bias + sframe_segment->p_vaddr;
    image->decoder = sframe_decode(
        (const char *)image->file_data + sframe_segment->p_offset,
        (size_t)sframe_segment->p_filesz, &error);
    if (image->decoder == NULL) {
        set_image_error(image, "cannot decode %s SFrame: %s", mapping->path,
                        sframe_errmsg(error));
        return;
    }
    if (sframe_decoder_get_version(image->decoder) != SFRAME_VERSION_3) {
        set_image_error(image, "%s SFrame is not version 3", mapping->path);
        return;
    }
    if (sframe_decoder_get_abi_arch(image->decoder) !=
        SFRAME_ABI_AMD64_ENDIAN_LITTLE) {
        set_image_error(image, "%s SFrame is not AMD64 little-endian",
                        mapping->path);
        return;
    }
    image->valid = 1;
    snprintf(image->error, sizeof(image->error), "ok");
}

static sframe_image_t *image_for_pc(sframe_walk_context_t *context,
                                    uint64_t lookup_pc, char *error,
                                    size_t error_size) {
    const process_mapping_t *mapping =
        process_maps_find(context->mappings, lookup_pc);

    if (mapping == NULL) {
        snprintf(error, error_size, "PC %#" PRIx64 " is not mapped",
                 lookup_pc);
        return NULL;
    }
    if (!process_mapping_is_executable(mapping)) {
        snprintf(error, error_size, "PC %#" PRIx64 " is not executable",
                 lookup_pc);
        return NULL;
    }
    if (!process_mapping_is_file_backed(mapping)) {
        snprintf(error, error_size,
                 "PC %#" PRIx64 " is not in a file-backed ELF mapping",
                 lookup_pc);
        return NULL;
    }

    for (size_t i = 0; i < context->images.count; i++) {
        sframe_image_t *image = &context->images.items[i];

        if (!image_matches_mapping(image, mapping))
            continue;
        if (!image->valid) {
            snprintf(error, error_size, "%s", image->error);
            return NULL;
        }
        return image;
    }

    if (!reserve_images(&context->images)) {
        snprintf(error, error_size, "out of memory caching SFrame images");
        return NULL;
    }

    sframe_image_t *image =
        &context->images.items[context->images.count++];
    memset(image, 0, sizeof(*image));
    load_sframe_image(context, mapping, lookup_pc, image);
    if (!image->valid) {
        snprintf(error, error_size, "%s", image->error);
        return NULL;
    }
    return image;
}

static int pc_relative_to_section(const sframe_image_t *image, uint64_t pc,
                                  int64_t *relative) {
    if (pc >= image->section_address) {
        uint64_t difference = pc - image->section_address;

        if (difference > INT64_MAX)
            return 0;
        *relative = (int64_t)difference;
    } else {
        uint64_t difference = image->section_address - pc;

        if (difference > (uint64_t)INT64_MAX + 1)
            return 0;
        *relative = difference == (uint64_t)INT64_MAX + 1
                        ? INT64_MIN
                        : -(int64_t)difference;
    }
    return 1;
}

static int find_sframe_descriptor(const sframe_image_t *image,
                                  int64_t relative_pc,
                                  uint32_t *function_rows,
                                  unsigned char *function_info,
                                  unsigned char *function_info2) {
    uint32_t count = sframe_decoder_get_num_fidx(image->decoder);
    int pc_relative =
        (sframe_decoder_get_flags(image->decoder) &
         SFRAME_F_FDE_FUNC_START_PCREL) != 0;

    for (uint32_t i = 0; i < count; i++) {
        uint32_t rows = 0;
        uint32_t function_size = 0;
        int64_t function_start = 0;
        unsigned char info = 0;
        unsigned char info2 = 0;
        uint8_t repeat_size = 0;
        uint32_t start_field_offset;
        int error = 0;

        if (sframe_decoder_get_funcdesc_v3(
                image->decoder, i, &rows, &function_size, &function_start,
                &info, &info2, &repeat_size) != 0)
            continue;
        if (pc_relative) {
            start_field_offset = sframe_decoder_get_offsetof_fde_start_addr(
                image->decoder, i, &error);
            if (error != 0 ||
                function_start > INT64_MAX - (int64_t)start_field_offset)
                continue;
            function_start += (int64_t)start_field_offset;
        }
        if (relative_pc >= function_start &&
            (uint64_t)relative_pc - (uint64_t)function_start <
                function_size) {
            *function_rows = rows;
            *function_info = info;
            *function_info2 = info2;
            return 1;
        }
    }
    return 0;
}

static int lookup_sframe_rule(sframe_walk_context_t *context,
                              uint64_t lookup_pc, sframe_rule_t *rule,
                              char *reason, size_t reason_size) {
    sframe_frame_row_entry row;
    sframe_image_t *image =
        image_for_pc(context, lookup_pc, reason, reason_size);
    int64_t relative_pc;
    unsigned char function_info = 0;
    unsigned char function_info2 = 0;
    uint32_t function_rows = 0;
    uint32_t fde_type;
    int error = 0;

    if (image == NULL)
        return 0;
    if (!pc_relative_to_section(image, lookup_pc, &relative_pc)) {
        snprintf(reason, reason_size, "SFrame PC offset overflow at %#" PRIx64,
                 lookup_pc);
        return 0;
    }
    if (!find_sframe_descriptor(image, relative_pc, &function_rows,
                                &function_info, &function_info2)) {
        snprintf(reason, reason_size, "no SFrame FDE covers %#" PRIx64,
                 lookup_pc);
        return 0;
    }
    fde_type = SFRAME_V3_FDE_TYPE(function_info2);
    if (fde_type != SFRAME_FDE_TYPE_DEFAULT) {
        snprintf(reason, reason_size,
                 "unsupported SFrame FLEX FDE at %#" PRIx64, lookup_pc);
        return 0;
    }
    if (SFRAME_V3_FDE_SIGNAL_P(function_info)) {
        snprintf(reason, reason_size,
                 "unsupported SFrame signal frame at %#" PRIx64, lookup_pc);
        return 0;
    }
    if (function_rows == 0) {
        memset(rule, 0, sizeof(*rule));
        rule->ra_undefined = 1;
        return 1;
    }
    if (sframe_find_fre(image->decoder, relative_pc, &row) != 0) {
        snprintf(reason, reason_size, "no SFrame FRE covers %#" PRIx64,
                 lookup_pc);
        return 0;
    }

    memset(rule, 0, sizeof(*rule));
    error = 0;
    rule->ra_undefined =
        sframe_fre_get_ra_undefined_p(image->decoder, &row, &error);
    if (error != 0) {
        snprintf(reason, reason_size,
                 "invalid SFrame RA state at %#" PRIx64, lookup_pc);
        return 0;
    }
    if (rule->ra_undefined)
        return 1;

    rule->base_register = sframe_fre_get_base_reg_id(&row, &error);
    if (error != 0 || (rule->base_register != SFRAME_BASE_REG_FP &&
                       rule->base_register != SFRAME_BASE_REG_SP)) {
        snprintf(reason, reason_size, "invalid SFrame CFA base at %#" PRIx64,
                 lookup_pc);
        return 0;
    }

    error = 0;
    rule->cfa_offset = sframe_fre_get_cfa_offset(
        image->decoder, &row, fde_type, &error);
    if (error != 0) {
        snprintf(reason, reason_size, "missing SFrame CFA at %#" PRIx64,
                 lookup_pc);
        return 0;
    }

    error = 0;
    rule->ra_offset = sframe_fre_get_ra_offset(
        image->decoder, &row, fde_type, &error);
    if (error != 0) {
        snprintf(reason, reason_size,
                 "missing SFrame RA recovery at %#" PRIx64, lookup_pc);
        return 0;
    }

    error = 0;
    rule->fp_offset = sframe_fre_get_fp_offset(
        image->decoder, &row, fde_type, &error);
    if (error == SFRAME_ERR_FREOFFSET_NOPRESENT) {
        rule->fp_tracked = 0;
    } else if (error != 0) {
        snprintf(reason, reason_size,
                 "invalid SFrame FP recovery at %#" PRIx64, lookup_pc);
        return 0;
    } else {
        rule->fp_tracked = 1;
    }
    return 1;
}

static void walk_sframe(sframe_walk_context_t *context,
                        const struct user_regs_struct *registers,
                        verifier_trace_t *trace) {
    uint64_t ip = registers->rip;
    uint64_t sp = registers->rsp;
    uint64_t bp = registers->rbp;

    trace->name = "sframe-v3";
    for (;;) {
        sframe_rule_t rule;
        char rule_error[SFRAME_REASON_SIZE];
        uint64_t lookup_ip = trace->count == 0 || ip == 0 ? ip : ip - 1;
        uint64_t cfa_base;
        uint64_t cfa;
        uint64_t ra_address;
        uint64_t return_ip;
        uint64_t caller_bp = bp;

        if (verifier_trace_has_state(trace, ip, sp, bp)) {
            verifier_trace_set_reason(
                trace, 0,
                "cycle at ip=%#" PRIx64 " sp=%#" PRIx64 " bp=%#" PRIx64,
                ip, sp, bp);
            return;
        }
        if (ip == 0) {
            if (!verifier_trace_append(trace, ip, lookup_ip, sp, bp, 0))
                return;
            verifier_trace_set_reason(trace, 1, "zero instruction pointer");
            return;
        }
        if (!lookup_sframe_rule(context, lookup_ip, &rule, rule_error,
                                sizeof(rule_error))) {
            if (!verifier_trace_append(trace, ip, lookup_ip, sp, bp, 0))
                return;
            verifier_trace_set_reason(trace, 0, "%s", rule_error);
            return;
        }

        if (rule.ra_undefined) {
            if (!verifier_trace_append(trace, ip, lookup_ip, sp, bp, 0))
                return;
            verifier_trace_set_reason(
                trace, 1, "SFrame marks the return address undefined");
            return;
        }

        cfa_base = rule.base_register == SFRAME_BASE_REG_FP ? bp : sp;
        if (!add_signed_offset(cfa_base, rule.cfa_offset, &cfa)) {
            verifier_trace_set_reason(trace, 0,
                                      "CFA overflow at ip=%#" PRIx64, ip);
            return;
        }
        if (!verifier_trace_append(trace, ip, lookup_ip, sp, bp, cfa))
            return;
        if (!add_signed_offset(cfa, rule.ra_offset, &ra_address) ||
            !context->read_u64(context->read_context, ra_address,
                               &return_ip)) {
            verifier_trace_set_reason(
                trace, 0, "cannot recover RA at ip=%#" PRIx64 ": %s", ip,
                strerror(errno));
            return;
        }
        if (rule.fp_tracked) {
            uint64_t fp_address;

            if (!add_signed_offset(cfa, rule.fp_offset, &fp_address) ||
                !context->read_u64(context->read_context, fp_address,
                                   &caller_bp)) {
                verifier_trace_set_reason(
                    trace, 0,
                    "cannot recover FP at ip=%#" PRIx64 ": %s", ip,
                    strerror(errno));
                return;
            }
        }
        if (return_ip == 0) {
            verifier_trace_set_reason(
                trace, 0,
                "recovered a zero RA without an undefined-RA row");
            return;
        }

        ip = return_ip;
        sp = cfa;
        bp = caller_bp;
    }
}

static void destroy_images(image_table_t *images) {
    for (size_t i = 0; i < images->count; i++) {
        sframe_image_t *image = &images->items[i];

        if (image->decoder != NULL)
            sframe_decoder_free(&image->decoder);
        if (image->file_data != NULL)
            munmap(image->file_data, image->file_size);
    }
    free(images->items);
    memset(images, 0, sizeof(*images));
}

void verifier_sframe_walk(
    const process_maps_t *mappings,
    const struct user_regs_struct *registers,
    verifier_sframe_read_u64_fn *read_u64, void *read_context,
    verifier_trace_t *trace) {
    sframe_walk_context_t context = {
        .mappings = mappings,
        .read_u64 = read_u64,
        .read_context = read_context,
    };

    walk_sframe(&context, registers, trace);
    destroy_images(&context.images);
}
