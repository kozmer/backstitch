#pragma once

/**
 * @file
 * @brief   process inspection and memory access for the remote runner
 * @ingroup backstitch_remote
 *
 * status, memory-copy and tail-capture functions return 1 on success or 0
 * with errno set. memory copies try process_vm_readv/process_vm_writev first;
 * ptrace is the fallback if the initial attempt fails, and requires a stopped
 * task owned by the caller. nonzero copies require a valid buffer and a
 * nonwrapping range. zero-length copies succeed without access; failed copies
 * may modify a prefix of the destination.
 */

#include "process/maps.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct user_regs_struct;

/** @addtogroup backstitch_remote
 * @{
 */

#define REMOTE_NATIVE_TAIL_MAX_RECORDS 32U

/** @brief   one frame-pointer record copied from the target stack */
typedef struct remote_native_tail_record {
    uintptr_t address;
    uintptr_t next_rbp;
    uintptr_t return_pc;
} remote_native_tail_record_t;

/** @brief   native tail in increasing stack-address order */
typedef struct remote_native_tail_snapshot {
    uintptr_t root_rbp;
    size_t count;
    remote_native_tail_record_t records[REMOTE_NATIVE_TAIL_MAX_RECORDS];
} remote_native_tail_snapshot_t;

/** @brief   require a process-leader tid with seccomp, cet shadow stacks and ibt disabled */
int remote_target_status_compatible(pid_t leader_tid, char *error,
                                    size_t error_size);

int remote_memory_read(pid_t pid, uintptr_t address, void *buffer,
                       size_t size);

int remote_memory_write(pid_t pid, uintptr_t address, const void *buffer,
                        size_t size);

/** @brief   require a readable, writable mapping whose label starts with `[stack` */
int remote_mapping_is_writable_stack(const process_mapping_t *mapping);

/** @brief   capture a native rbp tail from the saved registers of a stopped
 * task.
 *
 * records must be aligned and increasing within the writable stack mapping,
 * with file-backed executable return pcs. the suffix starts at the first
 * return into `libc`, has at least two records and ends with a zero rbp link.
 *
 * inputs must describe the same task; other threads may race shared memory.
 * leave `snapshot` unchanged on failure.
 */
int remote_native_tail_snapshot_find(
    pid_t pid, const process_maps_t *maps,
    const struct user_regs_struct *registers,
    const process_file_id_t *libc,
    remote_native_tail_snapshot_t *snapshot);

/** @brief   return only the root address from
 * `remote_native_tail_snapshot_find()`.
 *
 * leave `tail_rbp` unchanged on failure.
 */
int remote_native_tail_find(pid_t pid, const process_maps_t *maps,
                            const struct user_regs_struct *registers,
                            const process_file_id_t *libc,
                            uintptr_t *tail_rbp);

/** @} */
