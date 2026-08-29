#pragma once

/**
 * @file
 * @brief   synthetic stack layout shared by local and remote runners
 * @ingroup backstitch_core
 *
 * functions return 1 on success or 0 with errno set on failure.
 */

#include <stddef.h>
#include <stdint.h>

/** @addtogroup backstitch_core
 * @{
 */

#define SYNTHETIC_PLAN_MAX_DONORS 8U
#define SYNTHETIC_PLAN_MAX_ROOTS 32U
#define SYNTHETIC_PLAN_MAX_FRAMES \
    (SYNTHETIC_PLAN_MAX_DONORS + SYNTHETIC_PLAN_MAX_ROOTS)
#define SYNTHETIC_PLAN_CONTROL_WORD_COUNT 2U
#define SYNTHETIC_PLAN_FRAME_ALIGNMENT 16U
#define SYNTHETIC_PLAN_WORKSPACE_SIZE (64U * 1024U)
/* minimum space below entry rsp for the real call chain. */
#define SYNTHETIC_PLAN_STACK_HEADROOM 32768U
/* perf's documented dwarf stack-copy limit. */
#define SYNTHETIC_PLAN_MAX_CAPTURE_SIZE 65528U
#define SYNTHETIC_PLAN_CONTROL_AREA_SIZE 24U
#define SYNTHETIC_PLAN_MAX_LAYOUT_SIZE  \
    (SYNTHETIC_PLAN_CONTROL_AREA_SIZE + \
     16U * SYNTHETIC_PLAN_MAX_FRAMES)

/** @brief   amd64 frame record in target memory */
typedef struct synthetic_frame_record {
    uintptr_t next_rbp;
    uintptr_t return_pc;
} synthetic_frame_record_t;

/** @brief   fabricated-stack layout containing target addresses; owns no memory
 *
 * records are in unwind order, with donors before the copied native tail.
 */
typedef struct synthetic_plan {
    uintptr_t workspace_base;
    size_t workspace_size;
    uintptr_t layout_address;
    size_t layout_size;
    size_t stack_headroom;
    uintptr_t synthetic_rsp;
    uintptr_t synthetic_rbp;
    /* addresses of the bridge and private-restoration return slots. */
    uintptr_t control_slots[SYNTHETIC_PLAN_CONTROL_WORD_COUNT];
    size_t donor_count;
    size_t root_count;
    size_t frame_count;
    synthetic_frame_record_t records[SYNTHETIC_PLAN_MAX_FRAMES];
} synthetic_plan_t;

/** @brief   build a bounded donor/root chain with a zero terminal rbp link
 *
 * reserve stack headroom, two return slots and padding. entry rsp is 8 modulo
 * 16; frame records are 16-byte aligned.
 *
 * check bounds, arithmetic and the perf capture limit, not executable
 * provenance or unwind metadata. inputs may alias `plan`; leave unchanged
 * on failure.
 */
int synthetic_plan_build(synthetic_plan_t *plan, uintptr_t workspace_base,
                         size_t workspace_size,
                         const uintptr_t *donor_return_pcs,
                         size_t donor_count,
                         const uintptr_t *root_return_pcs,
                         size_t root_count);

/** @brief   check that the layout matches `synthetic_plan_build()` output
 *
 * executable provenance and unwind compatibility are not checked. invalid
 * plans set errno to EINVAL.
 */
int synthetic_plan_validate(const synthetic_plan_t *plan);

/** @brief   write native-endian amd64 stack bytes with zeroed control words
 *
 * byte zero of `buffer` represents `plan->layout_address`, regardless of the
 * buffer's local address. check the plan and capacity before writing.
 * `buffer` may overlap `plan`.
 */
int synthetic_plan_materialize(const synthetic_plan_t *plan, void *buffer,
                               size_t buffer_size);

_Static_assert(sizeof(uintptr_t) == 8U, "synthetic requires amd64 words");
_Static_assert(offsetof(synthetic_frame_record_t, next_rbp) == 0U,
               "synthetic next-RBP offset");
_Static_assert(offsetof(synthetic_frame_record_t, return_pc) == 8U,
               "synthetic return-PC offset");
_Static_assert(sizeof(synthetic_frame_record_t) == 16U,
               "synthetic frame-record size");
_Static_assert(SYNTHETIC_PLAN_CONTROL_AREA_SIZE ==
                   3U * sizeof(uintptr_t),
               "synthetic control-area size");
_Static_assert(SYNTHETIC_PLAN_STACK_HEADROOM +
                       SYNTHETIC_PLAN_FRAME_ALIGNMENT - 1U +
                       SYNTHETIC_PLAN_MAX_LAYOUT_SIZE <=
                   SYNTHETIC_PLAN_MAX_CAPTURE_SIZE,
               "synthetic plan exceeds perf capture size");

/** @} */
