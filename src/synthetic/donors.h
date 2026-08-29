#pragma once

/**
 * @file
 * @brief   donor selection for synthetic stacks
 * @ingroup backstitch_core
 */

#include "synthetic/plan.h"

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_core
 * @{
 */

#define SYNTHETIC_DONOR_MIN_COUNT 4U
#define SYNTHETIC_DONOR_TARGET_COUNT 6U

/** @brief   resolve a named libc function to a conventional-frame return pc
 * @retval  1 donor found
 * @retval  0 skip the candidate
 * @retval  -1 fatal error; errno is set
 */
typedef int (*synthetic_donor_query_fn)(void *context, const char *name,
                                        uintptr_t *return_pc);

/** @brief   collect unique donor pcs in policy order
 *
 * skip missing or duplicate candidates. stop at the target count; require at
 * least the minimum.
 *
 * @return  1 on success, 0 with errno set and outputs unchanged
 */
int synthetic_donors_collect(
    synthetic_donor_query_fn query, void *context,
    uintptr_t return_pcs[SYNTHETIC_PLAN_MAX_DONORS], size_t *count);

/** @} */
