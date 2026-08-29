#pragma once

/**
 * @file
 * @brief   call-stack technique shared by c and the payload assembly
 * @ingroup backstitch_core
 */

/** @addtogroup backstitch_core
 * @{
 */

/* part of the flat-image abi, do not renumber :) */
#define SPOOF_TECHNIQUE_UNSET_VALUE 0
#define SPOOF_TECHNIQUE_DESYNC_VALUE 1
#define SPOOF_TECHNIQUE_SYNTHETIC_VALUE 2

#ifndef __ASSEMBLER__

typedef enum spoof_technique {
    SPOOF_TECHNIQUE_UNSET = SPOOF_TECHNIQUE_UNSET_VALUE,
    SPOOF_TECHNIQUE_DESYNC = SPOOF_TECHNIQUE_DESYNC_VALUE,
    SPOOF_TECHNIQUE_SYNTHETIC = SPOOF_TECHNIQUE_SYNTHETIC_VALUE,
} spoof_technique_t;

#endif

/** @} */
