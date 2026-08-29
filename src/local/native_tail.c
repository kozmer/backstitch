#include "local/native_tail.h"

#include "process/maps.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

int local_native_tail_snapshot_find(
    uintptr_t libc_pc, local_native_tail_snapshot_t *snapshot) {
    local_native_tail_record_t walked[LOCAL_NATIVE_TAIL_MAX_RECORDS];
    local_native_tail_snapshot_t found = {0};
    process_maps_t maps = {0};
    const process_mapping_t *libc_mapping;
    const process_mapping_t *stack_mapping;
    uintptr_t frame = (uintptr_t)__builtin_frame_address(0);
    uintptr_t stack_probe = (uintptr_t)&walked;
    size_t candidate_index = SIZE_MAX;
    size_t record_count = 0;
    int complete = 0;
    int saved_errno;

    if (libc_pc == 0 || snapshot == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (!process_maps_read(getpid(), &maps))
        return 0;

    libc_mapping = process_maps_find(&maps, libc_pc);
    stack_mapping = process_maps_find(&maps, stack_probe);
    if (!process_mapping_is_file_backed_executable(libc_mapping) ||
        !process_mapping_is_readable(stack_mapping) ||
        !process_mapping_is_writable(stack_mapping) ||
        process_mapping_is_executable(stack_mapping) ||
        stack_mapping->end - stack_mapping->start <
            2U * sizeof(uintptr_t) ||
        frame < stack_probe || frame < stack_mapping->start ||
        frame > stack_mapping->end - 2U * sizeof(uintptr_t) ||
        (frame & (sizeof(uintptr_t) - 1U)) != 0) {
        errno = ENOTSUP;
        goto failure;
    }

    while (record_count < LOCAL_NATIVE_TAIL_MAX_RECORDS) {
        const process_mapping_t *return_mapping;
        uintptr_t words[2];

        if (frame < stack_mapping->start ||
            frame > stack_mapping->end - sizeof(words)) {
            errno = ENOTSUP;
            goto failure;
        }
        memcpy(words, (const void *)frame, sizeof(words));
        if (words[1] == 0) {
            errno = ENOTSUP;
            goto failure;
        }
        return_mapping = process_maps_find(&maps, words[1] - 1U);
        if (!process_mapping_is_file_backed_executable(return_mapping)) {
            errno = ENOTSUP;
            goto failure;
        }

        walked[record_count] = (local_native_tail_record_t){
            .address = frame,
            .next_rbp = words[0],
            .return_pc = words[1],
        };
        if (candidate_index == SIZE_MAX &&
            process_mapping_matches_file_id(return_mapping,
                                            &libc_mapping->file))
            candidate_index = record_count;
        record_count++;

        if (words[0] == 0) {
            complete = 1;
            break;
        }
        if (words[0] <= frame ||
            words[0] > stack_mapping->end - sizeof(words) ||
            (words[0] & (sizeof(uintptr_t) - 1U)) != 0) {
            errno = ENOTSUP;
            goto failure;
        }
        frame = words[0];
    }

    if (!complete || candidate_index == SIZE_MAX ||
        record_count - candidate_index < 2U) {
        errno = ENOTSUP;
        goto failure;
    }

    found.root_rbp = walked[candidate_index].address;
    found.count = record_count - candidate_index;
    memcpy(found.records, &walked[candidate_index],
           found.count * sizeof(found.records[0]));
    *snapshot = found;
    process_maps_destroy(&maps);
    return 1;

failure:
    saved_errno = errno;
    process_maps_destroy(&maps);
    errno = saved_errno;
    return 0;
}
