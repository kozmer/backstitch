#pragma once

/**
 * @file
 * @brief   command-line argument parsing
 *
 * parsers return 1 on success or 0 for invalid or NULL input, leaving outputs
 * unchanged on failure. name helpers return static strings, or NULL for
 * invalid or unset values.
 */

#include "core/technique.h"
#include "unwind/spoof_unwind.h"

#include <sys/types.h>

/** @addtogroup backstitch_core
 * @{
 */

/** @brief   accept --desync or --synthetic, case-sensitive
 *
 * the caller enforces a single technique option.
 */
int backstitch_cli_parse_technique(const char *option,
                                   spoof_technique_t *technique);

const char *backstitch_cli_technique_name(spoof_technique_t technique);

/** @brief   accept --sframe or --dwarf, case-sensitive
 *
 * no fallback is chosen.
 */
int backstitch_cli_parse_unwind_format(const char *option,
                                       spoof_unwind_format_t *format);

const char *backstitch_cli_unwind_format_name(
    spoof_unwind_format_t format);

/** @brief   parse a decimal tid in [2, INT_MAX]
 *
 * existence and leader identity are checked separately. leading whitespace,
 * '+' and zeroes are accepted; trailing characters are rejected. errno does
 * not describe all failures.
 */
int backstitch_cli_parse_leader_tid(const char *text,
                                    pid_t *leader_tid);

/** @} */
