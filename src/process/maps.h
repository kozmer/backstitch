#pragma once

/**
 * @file
 * @brief   snapshots of `/proc/<pid>/maps`
 *
 * predicates return nonzero on a match and zero for NULL arguments.
 */

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/** @addtogroup backstitch_process
 * @{
 */

typedef struct process_file_id {
    unsigned int device_major;
    unsigned int device_minor;
    /** @brief   file inode, or zero for a mapping without file identity */
    uint64_t inode;
} process_file_id_t;

/** @brief   one mapping covering [start, end) */
typedef struct process_mapping {
    uintptr_t start;
    uintptr_t end;
    /** @brief   file offset corresponding to `start` */
    uint64_t file_offset;
    process_file_id_t file;
    /** @brief   four-character `rwxp`/`rwxs` permission string */
    char permissions[5];
    /** @brief   kernel pathname spelling, an empty string, or a bracketed label */
    char path[PATH_MAX];
} process_mapping_t;

/** @brief   owned mapping snapshot; subsequent address-space changes are not
 * tracked.
 *
 * initialize to zero. entries and borrowed pointers remain valid until
 * destruction or the next successful read.
 */
typedef struct process_maps {
    /** @brief   owned array of mapping records, or `NULL` for an empty snapshot */
    process_mapping_t *entries;
    size_t count;
} process_maps_t;

/** @brief   replace a snapshot from `/proc/<pid>/maps`
 *
 * skip malformed rows; an empty snapshot is valid. keep procfs pathname
 * spelling without decoding, strip separator whitespace and trailing cr/lf,
 * and truncate paths to PATH_MAX - 1 bytes.
 *
 * @param   maps zero-initialized or previously loaded snapshot
 * @return  1 on success, 0 with errno set and the old snapshot unchanged
 */
int process_maps_read(pid_t pid, process_maps_t *maps);

/** @brief   free and zero a snapshot
 *
 * NULL and empty snapshots are accepted.
 */
void process_maps_destroy(process_maps_t *maps);

/** @brief   return the first mapping containing `address`, or NULL
 *
 * the pointer is valid until destruction or a successful reload.
 */
const process_mapping_t *process_maps_find(const process_maps_t *maps,
                                           uintptr_t address);

/** @brief   return nonzero if all size bytes lie in one readable mapping
 *
 * rejects address overflow and ranges crossing a mapping boundary. a zero
 * size still requires address to belong to a readable mapping.
 */
int process_maps_range_is_readable(const process_maps_t *maps,
                                   uintptr_t address, size_t size);

int process_mapping_is_readable(const process_mapping_t *mapping);

int process_mapping_is_writable(const process_mapping_t *mapping);

int process_mapping_is_executable(const process_mapping_t *mapping);

/** @brief   require a nonzero inode and an absolute pathname
 *
 * the path is not reopened; a stored " (deleted)" suffix is left intact.
 */
int process_mapping_is_file_backed(const process_mapping_t *mapping);

int process_mapping_is_file_backed_executable(
    const process_mapping_t *mapping);

/** @brief   compare device numbers and nonzero inode, ignoring pathname */
int process_mapping_matches_file_id(const process_mapping_t *mapping,
                                    const process_file_id_t *file);

/** @brief   compare device numbers, nonzero inode and exact pathname when
 * grouping reopened images.
 *
 * different pathname spellings compare unequal.
 */
int process_mappings_same_file_and_path(const process_mapping_t *left,
                                        const process_mapping_t *right);

/** @} */
