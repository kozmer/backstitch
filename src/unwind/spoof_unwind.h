#pragma once

/**
 * @file
 * @brief   unwind metadata used to select spoofing sites
 * @ingroup backstitch_core
 */

/** @addtogroup backstitch_core
 * @{
 */

typedef enum spoof_unwind_format {
    SPOOF_UNWIND_UNSET,
    SPOOF_UNWIND_SFRAME,
    SPOOF_UNWIND_DWARF,
} spoof_unwind_format_t;

/** @} */
