#include "remote/remote_elf.h"

#include "remote/remote_process.h"

#include "core/diagnostic.h"

#include <elf.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

#ifndef PT_GNU_SFRAME
#define PT_GNU_SFRAME 0x6474e554
#endif
#ifndef PT_GNU_EH_FRAME
#define PT_GNU_EH_FRAME 0x6474e550
#endif

#define MAX_PROGRAM_HEADERS 256U
#define MAX_LOAD_SEGMENTS 16U
#define MAX_DYNAMIC_ENTRIES 65536U
#define MAX_DYNAMIC_TABLE_SIZE \
    (MAX_DYNAMIC_ENTRIES * sizeof(Elf64_Dyn))
#define MAX_HASH_BUCKETS (1024U * 1024U)
#define MAX_DYNAMIC_SYMBOLS (1024U * 1024U)
#define MAX_SFRAME_SIZE (64ULL * 1024ULL * 1024ULL)
#define MAX_EH_FRAME_HEADER_SIZE (64ULL * 1024ULL * 1024ULL)

_Static_assert(sizeof(Elf64_Addr) == sizeof(uintptr_t),
               "ELF addresses must match native pointers");

typedef struct load_segment {
    uintptr_t start;
    uintptr_t file_end;
    uintptr_t mapping_bias;
} load_segment_t;

typedef struct elf_candidate {
    pid_t pid;
    const process_maps_t *maps;
    remote_elf_image_t image;
    load_segment_t loads[MAX_LOAD_SEGMENTS];
    size_t load_count;
    uintptr_t dynamic_address;
    size_t dynamic_size;
    size_t soname_offset;
    int has_soname;
} elf_candidate_t;

typedef enum lookup_result {
    LOOKUP_INVALID = -1,
    LOOKUP_MISSING = 0,
    LOOKUP_FOUND = 1,
} lookup_result_t;

static int add_address(uintptr_t address, uint64_t offset,
                       uintptr_t *result) {
    if (offset > UINTPTR_MAX - address) {
        errno = EOVERFLOW;
        return 0;
    }
    *result = address + (uintptr_t)offset;
    return 1;
}

static int multiply_size(size_t left, size_t right, size_t *result) {
    if (left != 0 && right > SIZE_MAX / left) {
        errno = EOVERFLOW;
        return 0;
    }
    *result = left * right;
    return 1;
}

static int range_span(const unwind_executable_range_t *ranges,
                      size_t count, uintptr_t address, size_t size) {
    uintptr_t end;

    if (ranges == NULL || count == 0 || size == 0 ||
        size > UINTPTR_MAX - address)
        return 0;
    end = address + size;
    for (size_t i = 0; i < count; i++) {
        if (address >= ranges[i].start && end <= ranges[i].end)
            return 1;
    }
    return 0;
}

static size_t range_capacity(const unwind_executable_range_t *ranges,
                             size_t count, uintptr_t address) {
    for (size_t i = 0; ranges != NULL && i < count; i++) {
        if (address >= ranges[i].start && address < ranges[i].end)
            return (size_t)(ranges[i].end - address);
    }
    return 0;
}

static const load_segment_t *load_at(const elf_candidate_t *candidate,
                                     uintptr_t address) {
    for (size_t i = 0; i < candidate->load_count; i++) {
        if (address >= candidate->loads[i].start &&
            address < candidate->loads[i].file_end)
            return &candidate->loads[i];
    }
    return NULL;
}

static int mapped_span(const elf_candidate_t *candidate, uintptr_t address,
                       size_t size, int readable, int executable) {
    uintptr_t cursor = address;
    uintptr_t end;

    if (size == 0 || size > UINTPTR_MAX - address)
        return 0;
    end = address + size;
    while (cursor < end) {
        const load_segment_t *load = load_at(candidate, cursor);
        const process_mapping_t *mapping =
            process_maps_find(candidate->maps, cursor);
        uintptr_t mapping_bias;
        uintptr_t next;

        if (load == NULL ||
            !process_mapping_matches_file_id(mapping,
                                             &candidate->image.file) ||
            mapping->start < mapping->file_offset ||
            (readable && !process_mapping_is_readable(mapping)) ||
            (executable && !process_mapping_is_executable(mapping)))
            return 0;
        mapping_bias = mapping->start - mapping->file_offset;
        if (mapping_bias != load->mapping_bias)
            return 0;
        if (mapping->end <= cursor)
            return 0;
        next = mapping->end < load->file_end ? mapping->end : load->file_end;
        cursor = next < end ? next : end;
    }
    return 1;
}

static size_t mapped_file_capacity(const elf_candidate_t *candidate,
                                   uintptr_t address) {
    const load_segment_t *load = load_at(candidate, address);

    return load != NULL ? (size_t)(load->file_end - address) : 0;
}

static int candidate_read(const elf_candidate_t *candidate,
                          uintptr_t address, void *buffer, size_t size) {
    if (!mapped_span(candidate, address, size, 1, 0)) {
        errno = ENOEXEC;
        return 0;
    }
    return remote_memory_read(candidate->pid, address, buffer, size);
}

static int set_unique_address(uintptr_t *field, uintptr_t value) {
    if (*field != 0 && *field != value) {
        errno = ENOEXEC;
        return 0;
    }
    *field = value;
    return 1;
}

static int set_unique_size(size_t *field, uint64_t value) {
    if (value > SIZE_MAX || (*field != 0 && *field != (size_t)value)) {
        errno = ENOEXEC;
        return 0;
    }
    *field = (size_t)value;
    return 1;
}

static int dynamic_pointer(const elf_candidate_t *candidate,
                           uint64_t value, uintptr_t *address) {
    uintptr_t absolute;

    if (value <= UINTPTR_MAX) {
        absolute = (uintptr_t)value;
        if (mapped_span(candidate, absolute, 1, 1, 0)) {
            *address = absolute;
            return 1;
        }
    }
    return add_address(candidate->image.load_bias, value, address) &&
           mapped_span(candidate, *address, 1, 1, 0);
}

static int parse_dynamic_table(elf_candidate_t *candidate) {
    remote_elf_dynamic_snapshot_t *dynamic = &candidate->image.dynamic;
    size_t entry_count;
    int terminated = 0;
    uintptr_t string_value = 0;
    uintptr_t symbol_value = 0;
    uintptr_t gnu_hash_value = 0;
    uintptr_t sysv_hash_value = 0;
    size_t symbol_entry_size = 0;
    size_t symbol_bytes;

    if (candidate->dynamic_size < sizeof(Elf64_Dyn) ||
        candidate->dynamic_size > MAX_DYNAMIC_TABLE_SIZE ||
        !mapped_span(candidate, candidate->dynamic_address,
                     candidate->dynamic_size, 1, 0)) {
        errno = ENOEXEC;
        return 0;
    }
    entry_count = candidate->dynamic_size / sizeof(Elf64_Dyn);
    if (entry_count > MAX_DYNAMIC_ENTRIES)
        entry_count = MAX_DYNAMIC_ENTRIES;

    for (size_t i = 0; i < entry_count; i++) {
        Elf64_Dyn entry;
        uintptr_t entry_address;

        if (!multiply_size(i, sizeof(entry), &entry_address) ||
            !add_address(candidate->dynamic_address, entry_address,
                         &entry_address) ||
            !candidate_read(candidate, entry_address, &entry,
                            sizeof(entry)))
            return 0;
        if (entry.d_tag == DT_NULL) {
            terminated = 1;
            break;
        }
        switch (entry.d_tag) {
        case DT_STRTAB:
            if (!set_unique_address(&string_value,
                                    (uintptr_t)entry.d_un.d_ptr))
                return 0;
            break;
        case DT_STRSZ:
            if (!set_unique_size(&dynamic->string_table_size,
                                 entry.d_un.d_val))
                return 0;
            break;
        case DT_SYMTAB:
            if (!set_unique_address(&symbol_value,
                                    (uintptr_t)entry.d_un.d_ptr))
                return 0;
            break;
        case DT_SYMENT:
            if (!set_unique_size(&symbol_entry_size, entry.d_un.d_val))
                return 0;
            break;
        case DT_GNU_HASH:
            if (!set_unique_address(&gnu_hash_value,
                                    (uintptr_t)entry.d_un.d_ptr))
                return 0;
            break;
        case DT_HASH:
            if (!set_unique_address(&sysv_hash_value,
                                    (uintptr_t)entry.d_un.d_ptr))
                return 0;
            break;
        case DT_SONAME:
            if (candidate->has_soname &&
                candidate->soname_offset != entry.d_un.d_val) {
                errno = ENOEXEC;
                return 0;
            }
            if (entry.d_un.d_val > SIZE_MAX) {
                errno = ENOEXEC;
                return 0;
            }
            candidate->soname_offset = (size_t)entry.d_un.d_val;
            candidate->has_soname = 1;
            break;
        default:
            break;
        }
    }

    if (!terminated || string_value == 0 || symbol_value == 0 ||
        dynamic->string_table_size == 0 ||
        symbol_entry_size != sizeof(Elf64_Sym) ||
        !candidate->has_soname ||
        (gnu_hash_value == 0 && sysv_hash_value == 0) ||
        !dynamic_pointer(candidate, string_value,
                         &dynamic->string_table) ||
        !dynamic_pointer(candidate, symbol_value,
                         &dynamic->symbol_table) ||
        (gnu_hash_value != 0 &&
         !dynamic_pointer(candidate, gnu_hash_value,
                          &dynamic->gnu_hash)) ||
        (sysv_hash_value != 0 &&
         !dynamic_pointer(candidate, sysv_hash_value,
                          &dynamic->sysv_hash)) ||
        candidate->soname_offset >= dynamic->string_table_size ||
        !mapped_span(candidate, dynamic->string_table,
                     dynamic->string_table_size, 1, 0)) {
        errno = ENOEXEC;
        return 0;
    }
    symbol_bytes = mapped_file_capacity(candidate, dynamic->symbol_table);
    if (dynamic->string_table > dynamic->symbol_table) {
        size_t distance = dynamic->string_table - dynamic->symbol_table;

        if (distance < symbol_bytes)
            symbol_bytes = distance;
    }
    dynamic->symbol_limit = symbol_bytes / sizeof(Elf64_Sym);
    if (dynamic->symbol_limit == 0) {
        errno = ENOEXEC;
        return 0;
    }
    if (dynamic->symbol_limit > MAX_DYNAMIC_SYMBOLS)
        dynamic->symbol_limit = MAX_DYNAMIC_SYMBOLS;
    return 1;
}

static int read_dynamic_string(const elf_candidate_t *candidate,
                               size_t offset, char *buffer, size_t size) {
    const remote_elf_dynamic_snapshot_t *dynamic =
        &candidate->image.dynamic;
    size_t available;
    size_t count;
    uintptr_t address;

    if (size == 0 || offset >= dynamic->string_table_size) {
        errno = ENOEXEC;
        return 0;
    }
    available = dynamic->string_table_size - offset;
    count = available < size ? available : size;
    if (!add_address(dynamic->string_table, offset, &address) ||
        !candidate_read(candidate, address, buffer, count))
        return 0;
    if (memchr(buffer, '\0', count) == NULL) {
        errno = ENAMETOOLONG;
        return 0;
    }
    return 1;
}

static int lookup_read(const remote_elf_image_t *image, uintptr_t address,
                       void *buffer, size_t size) {
    if (!range_span(image->readable, image->readable_count, address, size)) {
        errno = ENOEXEC;
        return 0;
    }
    return remote_memory_read(image->pid, address, buffer, size);
}

static lookup_result_t dynamic_name_matches(
    const remote_elf_image_t *image, uint32_t offset, const char *wanted,
    size_t wanted_length) {
    const remote_elf_dynamic_snapshot_t *dynamic = &image->dynamic;
    size_t length = wanted_length + 1U;
    uintptr_t address;
    char name[REMOTE_ELF_MAX_SYMBOL_NAME + 1U];

    if (length > sizeof(name) || offset >= dynamic->string_table_size ||
        length > dynamic->string_table_size - offset) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    if (!add_address(dynamic->string_table, offset, &address) ||
        !lookup_read(image, address, name, length))
        return LOOKUP_INVALID;
    return memcmp(name, wanted, length) == 0 ? LOOKUP_FOUND
                                             : LOOKUP_MISSING;
}

static lookup_result_t symbol_at(
    const remote_elf_image_t *image, uint32_t index, const char *wanted,
    size_t wanted_length, remote_elf_symbol_extent_t *extent) {
    const remote_elf_dynamic_snapshot_t *dynamic = &image->dynamic;
    remote_elf_symbol_extent_t candidate_extent;
    lookup_result_t name_result;
    size_t offset;
    uintptr_t symbol_address;
    Elf64_Sym symbol;
    unsigned int type;
    unsigned int binding;

    if (index >= dynamic->symbol_limit) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    if (!multiply_size(index, sizeof(symbol), &offset) ||
        !add_address(dynamic->symbol_table, offset, &symbol_address) ||
        !lookup_read(image, symbol_address, &symbol, sizeof(symbol)))
        return LOOKUP_INVALID;

    name_result = dynamic_name_matches(image, symbol.st_name, wanted,
                                       wanted_length);
    if (name_result != LOOKUP_FOUND)
        return name_result;

    type = ELF64_ST_TYPE(symbol.st_info);
    binding = ELF64_ST_BIND(symbol.st_info);
    if (symbol.st_shndx == SHN_UNDEF ||
        symbol.st_shndx >= SHN_LORESERVE || symbol.st_value == 0 ||
        symbol.st_size == 0 || type != STT_FUNC ||
        (binding != STB_GLOBAL && binding != STB_WEAK)) {
        errno = ENOTSUP;
        return LOOKUP_INVALID;
    }
    if (symbol.st_size > SIZE_MAX ||
        !add_address(image->load_bias, symbol.st_value,
                     &candidate_extent.address) ||
        symbol.st_size > UINTPTR_MAX - candidate_extent.address) {
        errno = EOVERFLOW;
        return LOOKUP_INVALID;
    }
    candidate_extent.size = (size_t)symbol.st_size;
    if (!range_span(image->executable, image->executable_count,
                    candidate_extent.address, candidate_extent.size)) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    *extent = candidate_extent;
    return LOOKUP_FOUND;
}

static uint32_t gnu_hash_name(const char *name) {
    uint32_t value = 5381U;

    while (*name != '\0')
        value = value * 33U + (unsigned char)*name++;
    return value;
}

static lookup_result_t lookup_gnu_hash(
    const remote_elf_image_t *image, const char *name, size_t name_length,
    remote_elf_symbol_extent_t *extent) {
    const remote_elf_dynamic_snapshot_t *dynamic = &image->dynamic;
    uint32_t header[4];
    uint32_t hash = gnu_hash_name(name);
    uintptr_t bloom;
    uintptr_t buckets;
    uintptr_t chains;
    uintptr_t bucket_address;
    uint32_t symbol_index;
    size_t bloom_size;
    size_t buckets_size;
    size_t bucket_offset;
    size_t chain_count;

    if (dynamic->gnu_hash == 0)
        return LOOKUP_MISSING;
    if (!lookup_read(image, dynamic->gnu_hash, header, sizeof(header)))
        return LOOKUP_INVALID;
    if (header[0] == 0 || header[0] > MAX_HASH_BUCKETS ||
        header[1] >= MAX_DYNAMIC_SYMBOLS ||
        header[1] > dynamic->symbol_limit || header[2] == 0 ||
        header[2] > MAX_HASH_BUCKETS) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    if (!multiply_size(header[2], sizeof(Elf64_Xword), &bloom_size) ||
        !add_address(dynamic->gnu_hash, sizeof(header), &bloom) ||
        !add_address(bloom, bloom_size, &buckets) ||
        !multiply_size(header[0], sizeof(uint32_t), &buckets_size) ||
        !multiply_size(hash % header[0], sizeof(uint32_t), &bucket_offset) ||
        !add_address(buckets, bucket_offset, &bucket_address) ||
        !add_address(buckets, buckets_size, &chains))
        return LOOKUP_INVALID;
    if (!range_span(image->readable, image->readable_count, bloom,
                    bloom_size) ||
        !range_span(image->readable, image->readable_count, buckets,
                    buckets_size)) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    if (!lookup_read(image, bucket_address, &symbol_index,
                     sizeof(symbol_index)))
        return LOOKUP_INVALID;

    chain_count = range_capacity(image->readable, image->readable_count,
                                 chains) /
                  sizeof(uint32_t);
    if (chain_count > MAX_DYNAMIC_SYMBOLS)
        chain_count = MAX_DYNAMIC_SYMBOLS;
    if (chain_count > dynamic->symbol_limit - header[1])
        chain_count = dynamic->symbol_limit - header[1];

    if (symbol_index == 0)
        return LOOKUP_MISSING;
    if (symbol_index < header[1] ||
        symbol_index >= dynamic->symbol_limit ||
        symbol_index - header[1] >= chain_count)
        goto invalid;

    for (size_t chain_index = symbol_index - header[1];
         chain_index < chain_count; chain_index++) {
        uint32_t chain_value;
        uintptr_t chain_address;
        size_t chain_offset;
        lookup_result_t symbol_result;

        if (!multiply_size(symbol_index - header[1], sizeof(uint32_t),
                           &chain_offset) ||
            !add_address(chains, chain_offset, &chain_address) ||
            !lookup_read(image, chain_address, &chain_value,
                         sizeof(chain_value)))
            return LOOKUP_INVALID;
        if ((chain_value | 1U) == (hash | 1U)) {
            symbol_result = symbol_at(image, symbol_index, name,
                                      name_length, extent);
            if (symbol_result != LOOKUP_MISSING)
                return symbol_result;
        }
        if ((chain_value & 1U) != 0)
            return LOOKUP_MISSING;
        if (symbol_index + 1U >= dynamic->symbol_limit)
            goto invalid;
        symbol_index++;
    }

invalid:
    errno = ENOEXEC;
    return LOOKUP_INVALID;
}

static uint32_t sysv_hash_name(const char *name) {
    uint32_t value = 0;

    while (*name != '\0') {
        uint32_t high;

        value = (value << 4) + (unsigned char)*name++;
        high = value & 0xf0000000U;
        if (high != 0)
            value ^= high >> 24;
        value &= ~high;
    }
    return value;
}

static lookup_result_t lookup_sysv_hash(
    const remote_elf_image_t *image, const char *name, size_t name_length,
    remote_elf_symbol_extent_t *extent) {
    const remote_elf_dynamic_snapshot_t *dynamic = &image->dynamic;
    uint32_t header[2];
    uint32_t hash = sysv_hash_name(name);
    uintptr_t buckets;
    uintptr_t chains;
    uintptr_t entry_address;
    size_t buckets_size;
    size_t chains_size;
    size_t offset;
    uint32_t symbol_index;

    if (dynamic->sysv_hash == 0)
        return LOOKUP_MISSING;
    if (!lookup_read(image, dynamic->sysv_hash, header, sizeof(header)))
        return LOOKUP_INVALID;
    if (header[0] == 0 || header[0] > MAX_HASH_BUCKETS ||
        header[1] == 0 || header[1] > MAX_DYNAMIC_SYMBOLS ||
        header[1] > dynamic->symbol_limit) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    if (!add_address(dynamic->sysv_hash, sizeof(header), &buckets) ||
        !multiply_size(header[0], sizeof(uint32_t), &buckets_size) ||
        !add_address(buckets, buckets_size, &chains) ||
        !multiply_size(header[1], sizeof(uint32_t), &chains_size) ||
        !multiply_size(hash % header[0], sizeof(uint32_t), &offset) ||
        !add_address(buckets, offset, &entry_address))
        return LOOKUP_INVALID;
    if (!range_span(image->readable, image->readable_count, buckets,
                    buckets_size) ||
        !range_span(image->readable, image->readable_count, chains,
                    chains_size)) {
        errno = ENOEXEC;
        return LOOKUP_INVALID;
    }
    if (!lookup_read(image, entry_address, &symbol_index,
                     sizeof(symbol_index)))
        return LOOKUP_INVALID;

    for (uint32_t count = 0; symbol_index != STN_UNDEF; count++) {
        lookup_result_t symbol_result;

        if (count >= header[1] || symbol_index >= header[1])
            goto invalid;
        symbol_result = symbol_at(image, symbol_index, name, name_length,
                                  extent);
        if (symbol_result != LOOKUP_MISSING)
            return symbol_result;
        if (!multiply_size(symbol_index, sizeof(uint32_t), &offset) ||
            !add_address(chains, offset, &entry_address) ||
            !lookup_read(image, entry_address, &symbol_index,
                         sizeof(symbol_index)))
            return LOOKUP_INVALID;
    }
    return LOOKUP_MISSING;

invalid:
    errno = ENOEXEC;
    return LOOKUP_INVALID;
}

static int resolve_symbol(const remote_elf_image_t *image, const char *name,
                          size_t name_length,
                          remote_elf_symbol_extent_t *extent) {
    lookup_result_t gnu_result;
    lookup_result_t sysv_result;
    int gnu_errno;
    int sysv_errno;

    errno = 0;
    gnu_result = lookup_gnu_hash(image, name, name_length, extent);
    gnu_errno = gnu_result == LOOKUP_INVALID
                    ? (errno != 0 ? errno : ENOEXEC)
                    : 0;
    if (gnu_result == LOOKUP_FOUND)
        return 1;
    errno = 0;
    sysv_result = lookup_sysv_hash(image, name, name_length, extent);
    if (sysv_result == LOOKUP_FOUND)
        return 1;
    sysv_errno = sysv_result == LOOKUP_INVALID
                     ? (errno != 0 ? errno : ENOEXEC)
                     : 0;
    errno = gnu_errno != 0 ? gnu_errno
                           : (sysv_errno != 0 ? sysv_errno : ENOENT);
    return 0;
}

static int symbol_snapshot_valid(const remote_elf_image_t *image) {
    const remote_elf_dynamic_snapshot_t *dynamic = &image->dynamic;

    if (image->pid <= 0 || image->readable_count == 0 ||
        image->readable_count > REMOTE_ELF_MAX_READABLE_RANGES ||
        image->executable_count == 0 ||
        image->executable_count > REMOTE_ELF_MAX_EXECUTABLE_RANGES ||
        dynamic->string_table == 0 || dynamic->string_table_size == 0 ||
        dynamic->symbol_table == 0 || dynamic->symbol_limit == 0 ||
        dynamic->symbol_limit > MAX_DYNAMIC_SYMBOLS ||
        (dynamic->gnu_hash == 0 && dynamic->sysv_hash == 0) ||
        !range_span(image->readable, image->readable_count,
                    dynamic->string_table, dynamic->string_table_size) ||
        !range_span(image->readable, image->readable_count,
                    dynamic->symbol_table, sizeof(Elf64_Sym)) ||
        (dynamic->gnu_hash != 0 &&
         !range_span(image->readable, image->readable_count,
                     dynamic->gnu_hash, 4U * sizeof(uint32_t))) ||
        (dynamic->sysv_hash != 0 &&
         !range_span(image->readable, image->readable_count,
                     dynamic->sysv_hash, 2U * sizeof(uint32_t)))) {
        errno = ENOEXEC;
        return 0;
    }
    for (size_t i = 0; i < image->readable_count; i++) {
        if (image->readable[i].start >= image->readable[i].end) {
            errno = ENOEXEC;
            return 0;
        }
    }
    for (size_t i = 0; i < image->executable_count; i++) {
        if (image->executable[i].start >= image->executable[i].end) {
            errno = ENOEXEC;
            return 0;
        }
    }
    return 1;
}

int remote_elf_lookup_function(
    const remote_elf_image_t *image, const char *name,
    remote_elf_symbol_extent_t *extent) {
    remote_elf_symbol_extent_t resolved;
    size_t name_length;

    if (image == NULL || name == NULL || extent == NULL) {
        errno = EINVAL;
        return 0;
    }
    name_length = strnlen(name, REMOTE_ELF_MAX_SYMBOL_NAME + 1U);
    if (name_length == 0) {
        errno = EINVAL;
        return 0;
    }
    if (name_length > REMOTE_ELF_MAX_SYMBOL_NAME) {
        errno = ENAMETOOLONG;
        return 0;
    }
    if (!symbol_snapshot_valid(image) ||
        !resolve_symbol(image, name, name_length, &resolved))
        return 0;
    *extent = resolved;
    return 1;
}

static int load_candidate(pid_t pid, const process_maps_t *maps,
                          const process_mapping_t *mapping,
                          elf_candidate_t *candidate) {
    Elf64_Ehdr elf_header;
    Elf64_Phdr program_headers[MAX_PROGRAM_HEADERS];
    size_t program_headers_size;
    uintptr_t program_headers_address;
    uintptr_t load_bias = 0;
    int header_load_found = 0;
    int dynamic_found = 0;

    memset(candidate, 0, sizeof(*candidate));
    candidate->pid = pid;
    candidate->maps = maps;
    candidate->image.pid = pid;
    candidate->image.file = mapping->file;
    if (!remote_memory_read(pid, mapping->start, &elf_header,
                            sizeof(elf_header))) {
        errno = ENOEXEC;
        return 0;
    }
    if (memcmp(elf_header.e_ident, ELFMAG, SELFMAG) != 0 ||
        elf_header.e_ident[EI_CLASS] != ELFCLASS64 ||
        elf_header.e_ident[EI_DATA] != ELFDATA2LSB ||
        elf_header.e_ident[EI_VERSION] != EV_CURRENT ||
        elf_header.e_machine != EM_X86_64 || elf_header.e_type != ET_DYN ||
        elf_header.e_ehsize != sizeof(Elf64_Ehdr) ||
        elf_header.e_phentsize != sizeof(Elf64_Phdr) ||
        elf_header.e_phnum == 0 ||
        elf_header.e_phnum > MAX_PROGRAM_HEADERS ||
        !multiply_size(elf_header.e_phnum, sizeof(Elf64_Phdr),
                       &program_headers_size) ||
        !add_address(mapping->start, elf_header.e_phoff,
                     &program_headers_address)) {
        errno = ENOEXEC;
        return 0;
    }
    if (!remote_memory_read(pid, program_headers_address, program_headers,
                            program_headers_size)) {
        errno = ENOEXEC;
        return 0;
    }

    for (Elf64_Half i = 0; i < elf_header.e_phnum; i++) {
        const Elf64_Phdr *header = &program_headers[i];

        if (header->p_filesz > header->p_memsz) {
            errno = ENOEXEC;
            return 0;
        }
        if (header->p_type == PT_LOAD && header->p_offset == 0 &&
            elf_header.e_phoff <= header->p_filesz &&
            program_headers_size <=
                header->p_filesz - elf_header.e_phoff) {
            if (header_load_found || mapping->start < header->p_vaddr) {
                errno = ENOEXEC;
                return 0;
            }
            load_bias = mapping->start - (uintptr_t)header->p_vaddr;
            header_load_found = 1;
        }
    }
    if (!header_load_found) {
        errno = ENOEXEC;
        return 0;
    }
    candidate->image.load_bias = load_bias;

    for (Elf64_Half i = 0; i < elf_header.e_phnum; i++) {
        const Elf64_Phdr *header = &program_headers[i];
        uintptr_t start;
        uintptr_t file_end;

        if (header->p_type != PT_LOAD)
            continue;
        if (header->p_align > 1 &&
            ((header->p_align & (header->p_align - 1U)) != 0 ||
             header->p_vaddr % header->p_align !=
                 header->p_offset % header->p_align)) {
            errno = ENOEXEC;
            return 0;
        }
        if (!add_address(load_bias, header->p_vaddr, &start) ||
            header->p_memsz > UINTPTR_MAX - start ||
            header->p_filesz > UINTPTR_MAX - start ||
            start < header->p_offset ||
            candidate->load_count == MAX_LOAD_SEGMENTS) {
            errno = ENOEXEC;
            return 0;
        }
        file_end = start + (uintptr_t)header->p_filesz;
        if (header->p_filesz != 0) {
            candidate->loads[candidate->load_count++] = (load_segment_t){
                .start = start,
                .file_end = file_end,
                .mapping_bias = start - (uintptr_t)header->p_offset,
            };
        }
    }
    if (candidate->load_count == 0) {
        errno = ENOEXEC;
        return 0;
    }
    for (size_t i = 0; i < candidate->load_count; i++) {
        for (size_t j = i + 1U; j < candidate->load_count; j++) {
            if (candidate->loads[i].start < candidate->loads[j].file_end &&
                candidate->loads[j].start < candidate->loads[i].file_end) {
                errno = ENOEXEC;
                return 0;
            }
        }
    }

    for (Elf64_Half i = 0; i < elf_header.e_phnum; i++) {
        const Elf64_Phdr *header = &program_headers[i];
        uintptr_t start;

        if (!add_address(load_bias, header->p_vaddr, &start) ||
            header->p_memsz > UINTPTR_MAX - start) {
            errno = ENOEXEC;
            return 0;
        }

        if (header->p_type == PT_LOAD && (header->p_flags & PF_R) != 0) {
            if (header->p_filesz == 0 ||
                candidate->image.readable_count ==
                    REMOTE_ELF_MAX_READABLE_RANGES ||
                !mapped_span(candidate, start, (size_t)header->p_filesz,
                             1, 0)) {
                errno = ENOEXEC;
                return 0;
            }
            candidate->image.readable[candidate->image.readable_count++] =
                (unwind_executable_range_t){
                    .start = start,
                    .end = start + (uintptr_t)header->p_filesz,
            };
        }
        if (header->p_type == PT_LOAD && (header->p_flags & PF_X) != 0) {
            if (header->p_filesz == 0 ||
                candidate->image.executable_count ==
                    REMOTE_ELF_MAX_EXECUTABLE_RANGES ||
                !mapped_span(candidate, start, (size_t)header->p_filesz,
                             0, 1)) {
                errno = ENOEXEC;
                return 0;
            }
            candidate->image.executable[candidate->image.executable_count++] =
                (unwind_executable_range_t){
                    .start = start,
                    .end = start + (uintptr_t)header->p_filesz,
            };
        }
        if (header->p_type == PT_GNU_SFRAME) {
            if (candidate->image.sframe_address != 0 ||
                header->p_memsz == 0 ||
                header->p_filesz != header->p_memsz ||
                header->p_memsz > MAX_SFRAME_SIZE ||
                !mapped_span(candidate, start, (size_t)header->p_memsz,
                             1, 0)) {
                errno = ENOEXEC;
                return 0;
            }
            candidate->image.sframe_address = start;
            candidate->image.sframe_size = (size_t)header->p_memsz;
        }
        if (header->p_type == PT_GNU_EH_FRAME) {
            if (candidate->image.eh_frame_header_address != 0 ||
                header->p_memsz == 0 ||
                header->p_filesz != header->p_memsz ||
                header->p_memsz > MAX_EH_FRAME_HEADER_SIZE ||
                !mapped_span(candidate, start, (size_t)header->p_memsz,
                             1, 0)) {
                errno = ENOEXEC;
                return 0;
            }
            candidate->image.eh_frame_header_address = start;
            candidate->image.eh_frame_header_size =
                (size_t)header->p_memsz;
        }
        if (header->p_type == PT_DYNAMIC) {
            if (dynamic_found || header->p_memsz < sizeof(Elf64_Dyn) ||
                header->p_memsz > MAX_DYNAMIC_TABLE_SIZE ||
                !mapped_span(candidate, start, (size_t)header->p_memsz,
                             1, 0)) {
                errno = ENOEXEC;
                return 0;
            }
            candidate->dynamic_address = start;
            candidate->dynamic_size = (size_t)header->p_memsz;
            dynamic_found = 1;
        }
    }

    if (!dynamic_found || candidate->image.executable_count == 0 ||
        candidate->image.readable_count == 0) {
        errno = ENOEXEC;
        return 0;
    }
    if (!parse_dynamic_table(candidate)) {
        errno = ENOEXEC;
        return 0;
    }
    return 1;
}

int remote_elf_find_libc(pid_t pid, const process_maps_t *maps,
                         remote_elf_image_t *image, char *error,
                         size_t error_size) {
    elf_candidate_t match;
    int found = 0;
    int libc_seen = 0;

    if (pid <= 0 || maps == NULL || image == NULL) {
        errno = EINVAL;
        return 0;
    }
    memset(image, 0, sizeof(*image));
    memset(&match, 0, sizeof(match));
    backstitch_diagnostic_clear(error, error_size);

    for (size_t i = 0; i < maps->count; i++) {
        const process_mapping_t *mapping = &maps->entries[i];
        elf_candidate_t candidate;
        remote_elf_symbol_extent_t nanosleep;
        char soname[PATH_MAX];

        if (mapping->file_offset != 0 ||
            !process_mapping_is_readable(mapping) ||
            mapping->file.inode == 0 || mapping->path[0] == '\0' ||
            mapping->path[0] == '[')
            continue;
        if (!load_candidate(pid, maps, mapping, &candidate)) {
            errno = 0;
            continue;
        }
        if (!read_dynamic_string(&candidate, candidate.soname_offset,
                                 soname, sizeof(soname))) {
            errno = 0;
            continue;
        }
        if (strcmp(soname, "libc.so.6") != 0)
            continue;
        libc_seen = 1;
        if (!remote_elf_lookup_function(&candidate.image, "nanosleep",
                                        &nanosleep)) {
            backstitch_diagnostic_set(error, error_size,
                                      "cannot resolve nanosleep in target libc");
            return 0;
        }
        candidate.image.nanosleep_pc = nanosleep.address;
        if (found) {
            errno = ENOEXEC;
            backstitch_diagnostic_set(error, error_size,
                                      "target maps more than one libc.so.6 image");
            return 0;
        }
        match = candidate;
        found = 1;
    }

    if (!found) {
        errno = libc_seen ? ENOTSUP : ENOENT;
        backstitch_diagnostic_set(error, error_size,
                                  "target has no compatible libc.so.6 ELF image");
        return 0;
    }
    *image = match.image;
    return 1;
}

int remote_elf_read(void *context, uintptr_t address, void *buffer,
                    size_t size) {
    const remote_elf_image_t *image = context;
    if (image == NULL || buffer == NULL || size == 0 ||
        size > UINTPTR_MAX - address || image->readable_count == 0 ||
        image->readable_count > REMOTE_ELF_MAX_READABLE_RANGES) {
        errno = EINVAL;
        return 0;
    }
    if (!range_span(image->readable, image->readable_count, address,
                    size)) {
        errno = EACCES;
        return 0;
    }
    return remote_memory_read(image->pid, address, buffer, size);
}
