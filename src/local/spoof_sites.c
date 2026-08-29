#include "local/spoof_sites.h"

#include "unwind/eh_frame_resolver.h"
#include "unwind/sframe_resolver.h"

#include "core/diagnostic.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef PT_GNU_SFRAME
#define PT_GNU_SFRAME 0x6474e554
#endif
#ifndef PT_GNU_EH_FRAME
#define PT_GNU_EH_FRAME 0x6474e550
#endif

#define MAX_EXECUTABLE_RANGES 16U

typedef struct local_image {
    uintptr_t sframe_address;
    size_t sframe_size;
    uintptr_t eh_frame_header_address;
    size_t eh_frame_header_size;
    unwind_executable_range_t executable[MAX_EXECUTABLE_RANGES];
    size_t executable_count;
    int invalid;
} local_image_t;

typedef struct local_image_search {
    uintptr_t load_bias;
    local_image_t *image;
} local_image_search_t;

typedef struct spoof_sites_state {
    void *libc_handle;
    uintptr_t libc_base;
    unwind_executable_range_t executable[MAX_EXECUTABLE_RANGES];
    size_t executable_count;
    spoof_unwind_format_t unwind_format;
    sframe_resolver_t sframe_resolver;
    eh_frame_resolver_t eh_frame_resolver;
} spoof_sites_state_t;

static int executable_contains(const spoof_sites_state_t *state,
                               uintptr_t start, uintptr_t end) {
    if (start >= end)
        return 0;
    for (size_t i = 0; i < state->executable_count; i++) {
        const unwind_executable_range_t *range = &state->executable[i];

        if (start >= range->start && end <= range->end)
            return 1;
    }
    return 0;
}

static int find_image(struct dl_phdr_info *info, size_t size, void *data) {
    local_image_search_t *search = data;
    local_image_t *image = search->image;
    uintptr_t wanted = search->load_bias;
    int sframe_is_readable = 0;
    int eh_frame_header_is_readable = 0;
    (void)size;

    if (info->dlpi_addr != wanted)
        return 0;

    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *header = &info->dlpi_phdr[i];
        uintptr_t start;

        if (header->p_vaddr > UINTPTR_MAX - wanted) {
            image->invalid = 1;
            continue;
        }
        start = wanted + header->p_vaddr;

        if (header->p_type == PT_GNU_SFRAME) {
            if (image->sframe_address != 0 ||
                header->p_memsz == 0 || header->p_memsz > SIZE_MAX ||
                header->p_memsz > UINTPTR_MAX - start) {
                image->invalid = 1;
                continue;
            }
            image->sframe_address = start;
            image->sframe_size = (size_t)header->p_memsz;
        }
        if (header->p_type == PT_GNU_EH_FRAME) {
            if (image->eh_frame_header_address != 0 ||
                header->p_memsz == 0 || header->p_memsz > SIZE_MAX ||
                header->p_memsz > UINTPTR_MAX - start) {
                image->invalid = 1;
                continue;
            }
            image->eh_frame_header_address = start;
            image->eh_frame_header_size = (size_t)header->p_memsz;
        }
        if (header->p_type == PT_LOAD && (header->p_flags & PF_X) != 0) {
            if (image->executable_count == MAX_EXECUTABLE_RANGES ||
                header->p_filesz == 0 ||
                header->p_filesz > header->p_memsz ||
                header->p_filesz > UINTPTR_MAX - start) {
                image->invalid = 1;
                continue;
            }
            image->executable[image->executable_count++] =
                (unwind_executable_range_t){
                    .start = start,
                    .end = start + header->p_filesz,
            };
        }
    }

    if (image->sframe_address != 0 ||
        image->eh_frame_header_address != 0) {
        uintptr_t sframe_end =
            image->sframe_address + image->sframe_size;
        uintptr_t eh_frame_header_end =
            image->eh_frame_header_address + image->eh_frame_header_size;

        for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
            const ElfW(Phdr) *header = &info->dlpi_phdr[i];
            uintptr_t start;

            if (header->p_type != PT_LOAD ||
                (header->p_flags & PF_R) == 0 ||
                header->p_vaddr > UINTPTR_MAX - wanted)
                continue;
            start = wanted + header->p_vaddr;
            if (header->p_memsz <= UINTPTR_MAX - start &&
                image->sframe_address >= start &&
                sframe_end <= start + header->p_memsz) {
                sframe_is_readable = 1;
            }
            if (header->p_memsz <= UINTPTR_MAX - start &&
                image->eh_frame_header_address >= start &&
                eh_frame_header_end <= start + header->p_memsz)
                eh_frame_header_is_readable = 1;
        }
        if ((image->sframe_address != 0 && !sframe_is_readable) ||
            (image->eh_frame_header_address != 0 &&
             !eh_frame_header_is_readable))
            image->invalid = 1;
    }
    return 1;
}

static int open_metadata(spoof_sites_state_t *state,
                         uintptr_t libc_symbol,
                         spoof_unwind_format_t unwind_format,
                         char *error, size_t error_size) {
    local_image_t image = {0};
    local_image_search_t search = {.image = &image};
    Dl_info owner;

    if (dladdr((void *)libc_symbol, &owner) == 0 ||
        owner.dli_fbase == NULL)
        return 0;

    search.load_bias = (uintptr_t)owner.dli_fbase;
    if (dl_iterate_phdr(find_image, &search) == 0 || image.invalid ||
        image.executable_count == 0)
        return 0;

    if (unwind_format == SPOOF_UNWIND_SFRAME) {
        sframe_image_view_t view = {
            .sframe_address = image.sframe_address,
            .sframe_size = image.sframe_size,
            .executable_ranges = image.executable,
            .executable_range_count = image.executable_count,
        };

        if (image.sframe_address == 0) {
            backstitch_diagnostic_set(error, error_size,
                                      "libc has no PT_GNU_SFRAME metadata");
            errno = ENOTSUP;
            return 0;
        }
        if (!sframe_resolver_open(&state->sframe_resolver, &view,
                                  error, error_size))
            return 0;
    } else {
        eh_frame_image_view_t view = {
            .eh_frame_header_address = image.eh_frame_header_address,
            .eh_frame_header_size = image.eh_frame_header_size,
            .executable_ranges = image.executable,
            .executable_range_count = image.executable_count,
        };

        if (image.eh_frame_header_address == 0) {
            backstitch_diagnostic_set(error, error_size,
                                      "libc has no PT_GNU_EH_FRAME metadata");
            errno = ENOTSUP;
            return 0;
        }
        if (!eh_frame_resolver_open(&state->eh_frame_resolver, &view,
                                    error, error_size))
            return 0;
    }

    state->libc_base = search.load_bias;
    memcpy(state->executable, image.executable,
           image.executable_count * sizeof(image.executable[0]));
    state->executable_count = image.executable_count;
    return 1;
}

static void close_metadata(spoof_sites_state_t *state) {
    sframe_resolver_close(&state->sframe_resolver);
    eh_frame_resolver_close(&state->eh_frame_resolver);
}

int spoof_sites_open(spoof_sites_t *sites,
                     spoof_unwind_format_t unwind_format, char *error,
                     size_t error_size) {
    spoof_sites_state_t *state;
    const char *dl_error;
    int saved_errno;

    if (sites == NULL ||
        (unwind_format != SPOOF_UNWIND_SFRAME &&
         unwind_format != SPOOF_UNWIND_DWARF)) {
        errno = EINVAL;
        return 0;
    }
    if (sites->private_state != NULL) {
        backstitch_diagnostic_set(error, error_size,
                                  "the libc unwind resolver is already active");
        errno = EBUSY;
        return 0;
    }
    memset(sites, 0, sizeof(*sites));
    backstitch_diagnostic_clear(error, error_size);

    state = calloc(1, sizeof(*state));
    if (state == NULL)
        return 0;
    state->unwind_format = unwind_format;
    sites->private_state = state;

    state->libc_handle = dlopen("libc.so.6", RTLD_NOW | RTLD_LOCAL);
    if (state->libc_handle == NULL) {
        backstitch_diagnostic_set(error, error_size, "cannot open libc: %s",
                                  dlerror());
        errno = ENOENT;
        goto failure;
    }

    dlerror();
    sites->nanosleep_pc =
        (uintptr_t)dlsym(state->libc_handle, "nanosleep");
    dl_error = dlerror();
    if (dl_error != NULL || sites->nanosleep_pc == 0) {
        backstitch_diagnostic_set(error, error_size, "cannot resolve nanosleep: %s",
                                  dl_error != NULL ? dl_error : "null address");
        errno = ENOENT;
        goto failure;
    }
    errno = 0;
    if (!open_metadata(state, sites->nanosleep_pc, unwind_format,
                       error, error_size)) {
        if (error == NULL || error_size == 0 || error[0] == '\0')
            backstitch_diagnostic_set(
                error, error_size,
                "cannot inspect the selected libc unwind metadata");
        if (errno == 0)
            errno = ENOTSUP;
        goto failure;
    }
    sites->unwind_bridge_pc =
        unwind_format == SPOOF_UNWIND_SFRAME
            ? sframe_resolver_find_bridge(&state->sframe_resolver,
                                          sites->nanosleep_pc)
            : eh_frame_resolver_find_bridge(&state->eh_frame_resolver,
                                            sites->nanosleep_pc);
    if (sites->unwind_bridge_pc == 0) {
        backstitch_diagnostic_set(error, error_size,
                                  "libc has no compatible %s unwind bridge",
                                  unwind_format == SPOOF_UNWIND_SFRAME
                                      ? "SFrame"
                                      : "DWARF");
        errno = ENOTSUP;
        goto failure;
    }
    return 1;

failure:
    saved_errno = errno;
    spoof_sites_close(sites);
    errno = saved_errno;
    return 0;
}

void spoof_sites_close(spoof_sites_t *sites) {
    spoof_sites_state_t *state;
    int saved_errno;

    if (sites == NULL)
        return;
    saved_errno = errno;
    state = sites->private_state;
    if (state != NULL) {
        close_metadata(state);
        if (state->libc_handle != NULL)
            (void)dlclose(state->libc_handle);
        free(state);
    }
    memset(sites, 0, sizeof(*sites));
    errno = saved_errno;
}

uintptr_t spoof_sites_find_call_rax(const spoof_sites_t *sites,
                                    uintptr_t target,
                                    uintptr_t bridge) {
    const spoof_sites_state_t *state;

    if (sites == NULL || sites->private_state == NULL)
        return 0;
    state = sites->private_state;
    if (state->unwind_format == SPOOF_UNWIND_SFRAME) {
        return sframe_resolver_find_call_rax(
            &state->sframe_resolver, target, bridge);
    }
    if (state->unwind_format == SPOOF_UNWIND_DWARF) {
        return eh_frame_resolver_find_call_rax(
            &state->eh_frame_resolver, target, bridge);
    }
    return 0;
}

int spoof_sites_find_function(const spoof_sites_t *sites, const char *name,
                              spoof_function_extent_t *function) {
    const spoof_sites_state_t *state;
    spoof_function_extent_t resolved;
    const ElfW(Sym) * symbol;
    const char *dl_error;
    void *symbol_info = NULL;
    void *address;
    Dl_info owner;
    unsigned int binding;
    unsigned int type;

    if (sites == NULL || sites->private_state == NULL || name == NULL ||
        name[0] == '\0' || function == NULL) {
        errno = EINVAL;
        return 0;
    }
    state = sites->private_state;

    dlerror();
    address = dlsym(state->libc_handle, name);
    dl_error = dlerror();
    if (dl_error != NULL || address == NULL) {
        errno = ENOENT;
        return 0;
    }

    memset(&owner, 0, sizeof(owner));
    if (dladdr1(address, &owner, &symbol_info, RTLD_DL_SYMENT) == 0 ||
        owner.dli_fbase == NULL || owner.dli_saddr == NULL ||
        owner.dli_sname == NULL || symbol_info == NULL) {
        errno = ENOEXEC;
        return 0;
    }
    symbol = symbol_info;
    type = ELF64_ST_TYPE(symbol->st_info);
    binding = ELF64_ST_BIND(symbol->st_info);
    if ((uintptr_t)owner.dli_fbase != state->libc_base ||
        owner.dli_saddr != address || strcmp(owner.dli_sname, name) != 0 ||
        symbol->st_shndx == SHN_UNDEF || symbol->st_shndx >= SHN_LORESERVE ||
        type != STT_FUNC ||
        (binding != STB_GLOBAL && binding != STB_WEAK) ||
        symbol->st_size == 0) {
        errno = ENOEXEC;
        return 0;
    }

    resolved.start = (uintptr_t)address;
    if (symbol->st_size > UINTPTR_MAX - resolved.start) {
        errno = EOVERFLOW;
        return 0;
    }
    resolved.end = resolved.start + (uintptr_t)symbol->st_size;
    if (!executable_contains(state, resolved.start, resolved.end)) {
        errno = ENOEXEC;
        return 0;
    }

    *function = resolved;
    return 1;
}

uintptr_t spoof_sites_find_compatible_pc(
    const spoof_sites_t *sites, const spoof_function_extent_t *function) {
    const spoof_sites_state_t *state;
    uintptr_t pc = 0;
    int saved_errno = errno;

    if (sites == NULL || sites->private_state == NULL || function == NULL)
        return 0;
    state = sites->private_state;
    if (!executable_contains(state, function->start, function->end))
        return 0;

    if (state->unwind_format == SPOOF_UNWIND_SFRAME) {
        pc = sframe_resolver_find_compatible_frame_pc(
            &state->sframe_resolver, function->start, function->end);
    } else if (state->unwind_format == SPOOF_UNWIND_DWARF) {
        pc = eh_frame_resolver_find_compatible_frame_pc(
            &state->eh_frame_resolver, function->start, function->end);
    }
    if (pc <= function->start || pc >= function->end)
        pc = 0;
    errno = saved_errno;
    return pc;
}

int spoof_sites_pc_is_compatible(const spoof_sites_t *sites, uintptr_t pc) {
    const spoof_sites_state_t *state;
    uintptr_t selected = 0;
    int saved_errno = errno;

    if (sites == NULL || sites->private_state == NULL || pc == 0 ||
        pc == UINTPTR_MAX)
        return 0;
    state = sites->private_state;
    if (!executable_contains(state, pc, pc + 1U))
        return 0;

    if (state->unwind_format == SPOOF_UNWIND_SFRAME) {
        selected = sframe_resolver_find_compatible_frame_pc(
            &state->sframe_resolver, pc, pc + 1U);
    } else if (state->unwind_format == SPOOF_UNWIND_DWARF) {
        selected = eh_frame_resolver_find_compatible_frame_pc(
            &state->eh_frame_resolver, pc, pc + 1U);
    }
    errno = saved_errno;
    return selected == pc;
}
