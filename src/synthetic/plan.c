#include "synthetic/plan.h"

#include <errno.h>
#include <string.h>

static int checked_address_add(uintptr_t base, size_t offset,
                               uintptr_t *result) {
    if (offset > UINTPTR_MAX - base)
        return 0;
    *result = base + offset;
    return 1;
}

static int checked_size_add(size_t left, size_t right, size_t *result) {
    if (right > SIZE_MAX - left)
        return 0;
    *result = left + right;
    return 1;
}

static int checked_size_multiply(size_t left, size_t right,
                                 size_t *result) {
    if (left != 0 && right > SIZE_MAX / left)
        return 0;
    *result = left * right;
    return 1;
}

static int build_plan(synthetic_plan_t *plan, uintptr_t workspace_base,
                      size_t workspace_size,
                      const uintptr_t *donor_return_pcs,
                      size_t donor_count,
                      const uintptr_t *root_return_pcs,
                      size_t root_count) {
    synthetic_plan_t candidate = {0};
    uintptr_t workspace_end;
    uintptr_t synthetic_rsp;
    uintptr_t synthetic_rbp;
    uintptr_t layout_end;
    uintptr_t headroom_end;
    size_t frame_count;
    size_t records_size;
    size_t layout_size;
    size_t adjustment;

    if (plan == NULL || workspace_base == 0 || workspace_size == 0 ||
        donor_return_pcs == NULL || donor_count == 0 ||
        root_return_pcs == NULL || root_count == 0) {
        errno = EINVAL;
        return 0;
    }
    if (donor_count > SYNTHETIC_PLAN_MAX_DONORS ||
        root_count > SYNTHETIC_PLAN_MAX_ROOTS) {
        errno = E2BIG;
        return 0;
    }
    if (!checked_size_add(donor_count, root_count, &frame_count) ||
        !checked_size_multiply(frame_count,
                               sizeof(synthetic_frame_record_t),
                               &records_size) ||
        !checked_size_add(SYNTHETIC_PLAN_CONTROL_AREA_SIZE, records_size,
                          &layout_size) ||
        !checked_address_add(workspace_base, workspace_size,
                             &workspace_end)) {
        errno = EOVERFLOW;
        return 0;
    }
    if (layout_size > SYNTHETIC_PLAN_MAX_CAPTURE_SIZE) {
        errno = E2BIG;
        return 0;
    }

    if (!checked_address_add(workspace_base,
                             SYNTHETIC_PLAN_STACK_HEADROOM,
                             &headroom_end)) {
        errno = EOVERFLOW;
        return 0;
    }
    adjustment =
        (8U + SYNTHETIC_PLAN_FRAME_ALIGNMENT -
         headroom_end % SYNTHETIC_PLAN_FRAME_ALIGNMENT) %
        SYNTHETIC_PLAN_FRAME_ALIGNMENT;
    if (!checked_address_add(headroom_end, adjustment, &synthetic_rsp)) {
        errno = EOVERFLOW;
        return 0;
    }
    if (synthetic_rsp > workspace_end ||
        layout_size > workspace_end - synthetic_rsp) {
        errno = ENOSPC;
        return 0;
    }
    if (!checked_address_add(synthetic_rsp,
                             SYNTHETIC_PLAN_CONTROL_AREA_SIZE,
                             &synthetic_rbp) ||
        !checked_address_add(synthetic_rsp, layout_size, &layout_end)) {
        errno = EOVERFLOW;
        return 0;
    }
    if (synthetic_rsp % SYNTHETIC_PLAN_FRAME_ALIGNMENT != 8U ||
        synthetic_rbp % SYNTHETIC_PLAN_FRAME_ALIGNMENT != 0 ||
        layout_end > workspace_end) {
        errno = EINVAL;
        return 0;
    }

    candidate.workspace_base = workspace_base;
    candidate.workspace_size = workspace_size;
    candidate.layout_address = synthetic_rsp;
    candidate.layout_size = layout_size;
    candidate.stack_headroom =
        (size_t)(synthetic_rsp - workspace_base);
    candidate.synthetic_rsp = synthetic_rsp;
    candidate.synthetic_rbp = synthetic_rbp;
    candidate.control_slots[0] = synthetic_rsp;
    if (!checked_address_add(synthetic_rsp, sizeof(uintptr_t),
                             &candidate.control_slots[1])) {
        errno = EOVERFLOW;
        return 0;
    }
    candidate.donor_count = donor_count;
    candidate.root_count = root_count;
    candidate.frame_count = frame_count;

    for (size_t i = 0; i < frame_count; i++) {
        uintptr_t frame_address;
        uintptr_t next_rbp = 0;
        uintptr_t return_pc = i < donor_count
                                  ? donor_return_pcs[i]
                                  : root_return_pcs[i - donor_count];
        size_t frame_offset;

        if (return_pc == 0) {
            errno = EINVAL;
            return 0;
        }
        if (!checked_size_multiply(i, sizeof(synthetic_frame_record_t),
                                   &frame_offset) ||
            !checked_address_add(synthetic_rbp, frame_offset,
                                 &frame_address)) {
            errno = EOVERFLOW;
            return 0;
        }
        if (i + 1U < frame_count &&
            !checked_address_add(frame_address,
                                 sizeof(synthetic_frame_record_t),
                                 &next_rbp)) {
            errno = EOVERFLOW;
            return 0;
        }
        candidate.records[i] = (synthetic_frame_record_t){
            .next_rbp = next_rbp,
            .return_pc = return_pc,
        };
    }

    *plan = candidate;
    return 1;
}

int synthetic_plan_build(synthetic_plan_t *plan, uintptr_t workspace_base,
                         size_t workspace_size,
                         const uintptr_t *donor_return_pcs,
                         size_t donor_count,
                         const uintptr_t *root_return_pcs,
                         size_t root_count) {
    return build_plan(plan, workspace_base, workspace_size,
                      donor_return_pcs, donor_count, root_return_pcs,
                      root_count);
}

static int plans_match(const synthetic_plan_t *left,
                       const synthetic_plan_t *right) {
    if (left->workspace_base != right->workspace_base ||
        left->workspace_size != right->workspace_size ||
        left->layout_address != right->layout_address ||
        left->layout_size != right->layout_size ||
        left->stack_headroom != right->stack_headroom ||
        left->synthetic_rsp != right->synthetic_rsp ||
        left->synthetic_rbp != right->synthetic_rbp ||
        left->donor_count != right->donor_count ||
        left->root_count != right->root_count ||
        left->frame_count != right->frame_count)
        return 0;

    for (size_t i = 0; i < SYNTHETIC_PLAN_CONTROL_WORD_COUNT; i++) {
        if (left->control_slots[i] != right->control_slots[i])
            return 0;
    }
    for (size_t i = 0; i < SYNTHETIC_PLAN_MAX_FRAMES; i++) {
        if (left->records[i].next_rbp != right->records[i].next_rbp ||
            left->records[i].return_pc != right->records[i].return_pc)
            return 0;
    }
    return 1;
}

int synthetic_plan_validate(const synthetic_plan_t *plan) {
    synthetic_plan_t expected;
    uintptr_t donors[SYNTHETIC_PLAN_MAX_DONORS];
    uintptr_t roots[SYNTHETIC_PLAN_MAX_ROOTS];
    size_t expected_count;

    if (plan == NULL || plan->donor_count == 0 || plan->root_count == 0 ||
        plan->donor_count > SYNTHETIC_PLAN_MAX_DONORS ||
        plan->root_count > SYNTHETIC_PLAN_MAX_ROOTS ||
        !checked_size_add(plan->donor_count, plan->root_count,
                          &expected_count) ||
        plan->frame_count != expected_count) {
        errno = EINVAL;
        return 0;
    }

    for (size_t i = 0; i < plan->donor_count; i++)
        donors[i] = plan->records[i].return_pc;
    for (size_t i = 0; i < plan->root_count; i++)
        roots[i] = plan->records[plan->donor_count + i].return_pc;

    if (!build_plan(&expected, plan->workspace_base, plan->workspace_size,
                    donors, plan->donor_count, roots, plan->root_count) ||
        !plans_match(plan, &expected)) {
        errno = EINVAL;
        return 0;
    }
    return 1;
}

int synthetic_plan_materialize(const synthetic_plan_t *plan, void *buffer,
                               size_t buffer_size) {
    unsigned char image[SYNTHETIC_PLAN_MAX_LAYOUT_SIZE] = {0};
    size_t records_size;

    if (buffer == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (!synthetic_plan_validate(plan))
        return 0;
    if (buffer_size < plan->layout_size) {
        errno = ENOSPC;
        return 0;
    }
    if (!checked_size_multiply(plan->frame_count,
                               sizeof(synthetic_frame_record_t),
                               &records_size)) {
        errno = EINVAL;
        return 0;
    }

    memcpy(image + SYNTHETIC_PLAN_CONTROL_AREA_SIZE, plan->records,
           records_size);
    memcpy(buffer, image, plan->layout_size);
    return 1;
}
