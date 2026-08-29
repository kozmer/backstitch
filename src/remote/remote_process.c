#include "remote/remote_process.h"

#include "core/diagnostic.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>

static int target_status_path(char *output, size_t size,
                              pid_t leader_tid) {
    int count = snprintf(output, size, "/proc/%ld/status",
                         (long)leader_tid);

    if (count < 0 || (size_t)count >= size) {
        errno = ENAMETOOLONG;
        return 0;
    }
    return 1;
}

int remote_target_status_compatible(pid_t leader_tid, char *error,
                                    size_t error_size) {
    char path[64];
    char *line = NULL;
    size_t capacity = 0;
    FILE *stream;
    int seccomp = 0;
    int shstk = 0;
    int ibt = 0;
    long thread_group = 0;
    int saved_errno;

    backstitch_diagnostic_clear(error, error_size);
    if (!target_status_path(path, sizeof(path), leader_tid))
        return 0;
    stream = fopen(path, "re");
    if (stream == NULL)
        return 0;
    while (getline(&line, &capacity, stream) >= 0) {
        if (sscanf(line, "Tgid:%ld", &thread_group) == 1)
            continue;
        if (sscanf(line, "Seccomp:%d", &seccomp) == 1)
            continue;
        if (strncmp(line, "x86_Thread_features:", 20) == 0 &&
            strstr(line, "shstk") != NULL)
            shstk = 1;
        if (strncmp(line, "x86_Thread_features:", 20) == 0 &&
            strstr(line, "ibt") != NULL)
            ibt = 1;
    }
    if (ferror(stream)) {
        saved_errno = errno != 0 ? errno : EIO;
        free(line);
        (void)fclose(stream);
        errno = saved_errno;
        return 0;
    }
    free(line);
    if (fclose(stream) != 0)
        return 0;

    if (thread_group <= 1 || thread_group > INT_MAX ||
        (pid_t)thread_group != leader_tid) {
        errno = EINVAL;
        backstitch_diagnostic_set(error, error_size,
                                  "target must be its process leader (Tgid %ld)",
                                  thread_group);
        return 0;
    }

    if (seccomp != 0) {
        errno = ENOTSUP;
        backstitch_diagnostic_set(error, error_size,
                                  "target has seccomp mode %d (unsupported)",
                                  seccomp);
        return 0;
    }
    if (shstk) {
        errno = ENOTSUP;
        backstitch_diagnostic_set(error, error_size,
                                  "target has an active CET shadow stack");
        return 0;
    }
    if (ibt) {
        errno = ENOTSUP;
        backstitch_diagnostic_set(error, error_size,
                                  "target has active CET indirect-branch tracking");
        return 0;
    }
    return 1;
}

static int remote_peek_word(pid_t pid, uintptr_t address,
                            unsigned long *word) {
    long value;

    errno = 0;
    value = ptrace(PTRACE_PEEKDATA, pid, (void *)address, NULL);
    if (value == -1 && errno != 0)
        return 0;
    memcpy(word, &value, sizeof(value));
    return 1;
}

static int remote_read_ptrace(pid_t pid, uintptr_t address, void *buffer,
                              size_t size) {
    unsigned char *output = buffer;
    size_t offset = 0;

    while (offset < size) {
        unsigned long word;
        size_t count = size - offset;

        if (!remote_peek_word(pid, address + offset, &word))
            return 0;
        if (count > sizeof(word))
            count = sizeof(word);
        memcpy(output + offset, &word, count);
        offset += count;
    }
    return 1;
}

static int remote_write_ptrace(pid_t pid, uintptr_t address,
                               const void *buffer, size_t size) {
    const unsigned char *input = buffer;
    size_t offset = 0;

    while (offset < size) {
        unsigned long word = 0;
        size_t count = size - offset;

        if (count > sizeof(word))
            count = sizeof(word);
        if (count != sizeof(word) &&
            !remote_peek_word(pid, address + offset, &word))
            return 0;
        memcpy(&word, input + offset, count);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(address + offset),
                   (void *)word) != 0)
            return 0;
        offset += count;
    }
    return 1;
}

int remote_memory_read(pid_t pid, uintptr_t address, void *buffer,
                       size_t size) {
    size_t offset = 0;

    while (offset < size) {
        struct iovec local = {
            .iov_base = (unsigned char *)buffer + offset,
            .iov_len = size - offset,
        };
        struct iovec remote = {
            .iov_base = (void *)(address + offset),
            .iov_len = size - offset,
        };
        ssize_t count = process_vm_readv(pid, &local, 1, &remote, 1, 0);

        if (count < 0) {
            if (errno == EINTR)
                continue;
            if (offset == 0)
                return remote_read_ptrace(pid, address, buffer, size);
            return 0;
        }
        if (count == 0) {
            errno = EIO;
            return 0;
        }
        offset += (size_t)count;
    }
    return 1;
}

int remote_memory_write(pid_t pid, uintptr_t address, const void *buffer,
                        size_t size) {
    size_t offset = 0;

    while (offset < size) {
        struct iovec local = {
            .iov_base = (void *)((const unsigned char *)buffer + offset),
            .iov_len = size - offset,
        };
        struct iovec remote = {
            .iov_base = (void *)(address + offset),
            .iov_len = size - offset,
        };
        ssize_t count = process_vm_writev(pid, &local, 1, &remote, 1, 0);

        if (count < 0) {
            if (errno == EINTR)
                continue;
            if (offset == 0)
                return remote_write_ptrace(pid, address, buffer, size);
            return 0;
        }
        if (count == 0) {
            errno = EIO;
            return 0;
        }
        offset += (size_t)count;
    }
    return 1;
}

int remote_mapping_is_writable_stack(const process_mapping_t *mapping) {
    return process_mapping_is_readable(mapping) &&
           process_mapping_is_writable(mapping) &&
           strncmp(mapping->path, "[stack", 6) == 0;
}

int remote_native_tail_snapshot_find(
    pid_t pid, const process_maps_t *maps,
    const struct user_regs_struct *registers,
    const process_file_id_t *libc,
    remote_native_tail_snapshot_t *snapshot) {
    remote_native_tail_record_t walked[REMOTE_NATIVE_TAIL_MAX_RECORDS];
    remote_native_tail_snapshot_t found = {0};
    const process_mapping_t *stack;
    uintptr_t frame;
    size_t records = 0;
    size_t candidate_index = SIZE_MAX;
    int complete = 0;

    if (pid <= 0 || maps == NULL || registers == NULL || libc == NULL ||
        snapshot == NULL) {
        errno = EINVAL;
        return 0;
    }
    stack = process_maps_find(maps, registers->rsp);
    frame = registers->rbp;
    if (!remote_mapping_is_writable_stack(stack) ||
        frame < registers->rsp ||
        frame < stack->start ||
        frame > stack->end - 2 * sizeof(uintptr_t) ||
        (frame & (sizeof(uintptr_t) - 1U)) != 0) {
        errno = ENOTSUP;
        return 0;
    }

    while (records < REMOTE_NATIVE_TAIL_MAX_RECORDS) {
        uintptr_t words[2];
        const process_mapping_t *return_mapping;

        if (frame < stack->start || frame > stack->end - sizeof(words)) {
            errno = ENOTSUP;
            return 0;
        }
        if (!remote_memory_read(pid, frame, words, sizeof(words)))
            return 0;
        if (words[1] == 0) {
            errno = ENOTSUP;
            return 0;
        }
        return_mapping = process_maps_find(maps, words[1] - 1);
        if (!process_mapping_is_file_backed_executable(return_mapping)) {
            errno = ENOTSUP;
            return 0;
        }
        walked[records].address = frame;
        walked[records].next_rbp = words[0];
        walked[records].return_pc = words[1];
        if (candidate_index == SIZE_MAX &&
            process_mapping_matches_file_id(return_mapping, libc)) {
            candidate_index = records;
        }
        records++;
        if (words[0] == 0) {
            complete = 1;
            break;
        }
        if (words[0] <= frame || words[0] > stack->end - sizeof(words) ||
            (words[0] & (sizeof(uintptr_t) - 1U)) != 0) {
            errno = ENOTSUP;
            return 0;
        }
        frame = words[0];
    }

    if (!complete || candidate_index == SIZE_MAX ||
        records - candidate_index < 2) {
        errno = ENOTSUP;
        return 0;
    }
    found.root_rbp = walked[candidate_index].address;
    found.count = records - candidate_index;
    memcpy(found.records, &walked[candidate_index],
           found.count * sizeof(found.records[0]));
    *snapshot = found;
    return 1;
}

int remote_native_tail_find(pid_t pid, const process_maps_t *maps,
                            const struct user_regs_struct *registers,
                            const process_file_id_t *libc,
                            uintptr_t *tail_rbp) {
    remote_native_tail_snapshot_t snapshot;

    if (tail_rbp == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (!remote_native_tail_snapshot_find(pid, maps, registers, libc,
                                          &snapshot))
        return 0;
    *tail_rbp = snapshot.root_rbp;
    return 1;
}
