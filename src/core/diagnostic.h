#pragma once

/**
 * @file
 * @brief   optional diagnostic buffers
 *
 * NULL or zero-sized buffers disable output. both helpers preserve errno.
 */

#include <stddef.h>

/** @addtogroup backstitch_core
 * @{
 */

void backstitch_diagnostic_clear(char *buffer, size_t size);

/** @brief   write a nul-terminated diagnostic, truncating it to fit
 * @param   format non-NULL printf format
 */
void backstitch_diagnostic_set(char *buffer, size_t size,
                               const char *format, ...)
    __attribute__((format(printf, 3, 4)));

/** @} */
