#pragma once

/**
 * @file
 * @brief   address-space primitives shared by the unwind readers
 * @ingroup backstitch_unwind
 */

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_unwind
 * @{
 */

/** @brief   read a complete range
 *
 * failure may modify a prefix of `buffer`.
 *
 * @return  1 on success, 0 on failure. set errno when available.
 */
typedef int (*unwind_memory_reader_fn)(void *context, uintptr_t address,
                                       void *buffer, size_t size);

/** @brief   half-open executable range in an elf image */
typedef struct unwind_executable_range {
    uintptr_t start;
    uintptr_t end;
} unwind_executable_range_t;

/** @} */
