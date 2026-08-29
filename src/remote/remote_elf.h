#pragma once

/**
 * @file
 * @brief   elf discovery in a remote process
 * @ingroup backstitch_remote
 *
 * functions return 1 on success or 0 with errno set. optional diagnostics may
 * be empty or truncated. addresses belong to the target, not the controller.
 */

#include "process/maps.h"
#include "unwind/unwind_image.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/** @addtogroup backstitch_remote
 * @{
 */

#define REMOTE_ELF_MAX_EXECUTABLE_RANGES 16U
#define REMOTE_ELF_MAX_READABLE_RANGES 16U
#define REMOTE_ELF_MAX_SYMBOL_NAME 127U

/** @brief   target dynamic-table addresses and lookup bounds; owns no storage */
typedef struct remote_elf_dynamic_snapshot {
    uintptr_t string_table;
    size_t string_table_size;
    uintptr_t symbol_table;
    size_t symbol_limit;
    uintptr_t gnu_hash;
    uintptr_t sysv_hash;
} remote_elf_dynamic_snapshot_t;

typedef struct remote_elf_symbol_extent {
    uintptr_t address;
    size_t size;
} remote_elf_symbol_extent_t;

/** @brief   target libc view, valid while its mappings remain unchanged
 *
 * an absent unwind segment has both address and size zero. owns no storage.
 */
typedef struct remote_elf_image {
    pid_t pid;
    process_file_id_t file;
    uintptr_t load_bias;
    remote_elf_dynamic_snapshot_t dynamic;
    uintptr_t nanosleep_pc;
    uintptr_t sframe_address;
    size_t sframe_size;
    uintptr_t eh_frame_header_address;
    size_t eh_frame_header_size;
    unwind_executable_range_t
        executable[REMOTE_ELF_MAX_EXECUTABLE_RANGES];
    size_t executable_count;
    unwind_executable_range_t readable[REMOTE_ELF_MAX_READABLE_RANGES];
    size_t readable_count;
} remote_elf_image_t;

/** @brief   locate libc by DT_SONAME and inspect its live elf image
 *
 * resolve nanosleep, load ranges and unwind segments from the target. `maps`
 * must describe `pid`. with valid arguments, `image` is cleared and populated
 * only on success.
 */
int remote_elf_find_libc(pid_t pid, const process_maps_t *maps,
                         remote_elf_image_t *image, char *error,
                         size_t error_size);

/** @brief   look up a defined global or weak STT_FUNC with a nonempty extent
 * inside one executable file-backed load.
 *
 * reject ifuncs. prefer gnu hash, falling back to sysv hash. `name` must be
 * nonempty and at most `REMOTE_ELF_MAX_SYMBOL_NAME` bytes. leave `extent`
 * unchanged on failure.
 */
int remote_elf_lookup_function(
    const remote_elf_image_t *image, const char *name,
    remote_elf_symbol_extent_t *extent);

/** @brief   read a nonzero range within the recorded readable, file-backed
 * loads.
 *
 * a failed read may modify a prefix of `buffer`.
 */
int remote_elf_read(void *context, uintptr_t address, void *buffer,
                    size_t size);

/** @} */
