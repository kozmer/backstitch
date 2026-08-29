#pragma once

/**
 * @file
 * @brief   native frame-tail capture for local runs
 * @ingroup backstitch_core
 */

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_core
 * @{
 */

#define LOCAL_NATIVE_TAIL_MAX_RECORDS 32U

/** @brief   one frame-pointer record copied from the native stack */
typedef struct local_native_tail_record {
    uintptr_t address;
    uintptr_t next_rbp;
    uintptr_t return_pc;
} local_native_tail_record_t;

/** @brief   native tail in innermost-to-outermost order */
typedef struct local_native_tail_snapshot {
    uintptr_t root_rbp;
    size_t count;
    local_native_tail_record_t records[LOCAL_NATIVE_TAIL_MAX_RECORDS];
} local_native_tail_snapshot_t;

/** @brief   capture a native rbp tail on the calling thread
 *
 * records must be aligned and increasing within the stack mapping, with
 * file-backed executable return pcs. the suffix starts at the first return
 * into the image containing `libc_pc`, has at least two records and ends with
 * a zero rbp link.
 *
 * @return  1 on success, 0 with errno set and `snapshot` unchanged
 */
int local_native_tail_snapshot_find(
    uintptr_t libc_pc, local_native_tail_snapshot_t *snapshot);

/** @} */
