#pragma once

/**
 * @file
 * @brief   flat payload input
 * @ingroup backstitch_core
 *
 * functions return 1 on success or 0 with errno set on failure.
 */

#include <stddef.h>

/** @addtogroup backstitch_core
 * @{
 */

#define FLAT_IMAGE_SOURCE_INIT {.descriptor = -1, .size = 0}

/** @brief   owned file descriptor and recorded size
 *
 * initialize with `FLAT_IMAGE_SOURCE_INIT`; do not copy an open sorce.
 */
typedef struct flat_image_source {
    int descriptor;
    size_t size;
} flat_image_source_t;

/** @brief   open a nonempty regular file no larger than `maximum_size`
 *
 * `source` must be closed and remains closed if opening fails.
 */
int flat_image_source_open(flat_image_source_t *source, const char *path,
                           size_t maximum_size);

/** @brief   read the recorded size at the current file offset into
 * `destination`.
 *
 * reject short files and elf containers; ignore bytes appended after open. a
 * failed read may modify a prefix of the buffer. the source stays open.
 */
int flat_image_source_read(const flat_image_source_t *source,
                           void *destination, size_t capacity);

/** @brief   close and reset the source, including after a close error
 *
 * closing an already closed source succeeds.
 */
int flat_image_source_close(flat_image_source_t *source);

/** @} */
