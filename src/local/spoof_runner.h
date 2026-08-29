#pragma once

/**
 * @file
 * @brief   run the flat payload in the current process
 * @ingroup backstitch_core
 *
 * initialize configurations with `spoof_config_init()` before use. run
 * functions return 1 on success or 0 with errno set. invalid arguments leave
 * the result unchanged; other failures leave outputs unspecified unless
 * stated otherwise. success includes unmapping the runner's resources.
 * cleanup preserves an earlier error.
 */

#include "payload/spoof.h"

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_core
 * @{
 */

#define SPOOF_IMAGE_MAX_WORKSPACE_SIZE (64U * 1024U)

/** @brief   prepare the payload immediately before entry
 *
 * the callback runs on the execution thread. it may update the configuration
 * and workspace, but must not retain or unmap them.
 *
 * @param   workspace zero-filled, page-aligned rw memory wit a guard page below
 * @return  nonzero to continue, zero to cancel. cancellation uses callback
 * errno, or ECANCELED if unset.
 */
typedef int (*spoof_image_prepare_fn)(spoof_config_t *config,
                                      void *workspace,
                                      size_t workspace_size,
                                      void *context);

/** @brief   borrowed arguments for a prepared local run */
typedef struct spoof_image_run_request {
    const char *path;
    spoof_config_t *config;
    uintptr_t *result;
    size_t workspace_size;
    spoof_image_prepare_fn prepare;
    void *prepare_context;
} spoof_image_run_request_t;

/** @brief   run a prepared payload on the calling thread
 *
 * a NULL callback requires zero workspace size. otherwise the size must be
 * between 1 and `SPOOF_IMAGE_MAX_WORKSPACE_SIZE`.
 */
int spoof_image_run_prepared(const spoof_image_run_request_t *request);

/** @brief   prepare and run on a new pthread, then join it
 *
 * the file-backed worker entry provides a native caller tail.
 *
 * configuration and results are copied back only after execution, cleanup and
 * join succeed. a failed join leaves worker state intact because the worker
 * may still be running.
 */
int spoof_image_run_thread_prepared(
    const spoof_image_run_request_t *request);

int spoof_image_run(const char *path, spoof_config_t *config,
                    uintptr_t *result);

int spoof_image_run_thread(const char *path, spoof_config_t *config,
                           uintptr_t *result);

/** @} */
