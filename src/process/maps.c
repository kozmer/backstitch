#include "process/maps.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int append_mapping(process_maps_t *maps, size_t *capacity,
                          const process_mapping_t *mapping) {
    process_mapping_t *replacement;
    size_t next;

    if (maps->count < *capacity) {
        maps->entries[maps->count++] = *mapping;
        return 1;
    }
    if (*capacity > SIZE_MAX / 2) {
        errno = EOVERFLOW;
        return 0;
    }
    next = *capacity == 0 ? 32 : *capacity * 2;
    if (next > SIZE_MAX / sizeof(*maps->entries)) {
        errno = EOVERFLOW;
        return 0;
    }
    replacement = realloc(maps->entries, next * sizeof(*maps->entries));
    if (replacement == NULL)
        return 0;
    maps->entries = replacement;
    *capacity = next;
    maps->entries[maps->count++] = *mapping;
    return 1;
}

int process_maps_read(pid_t pid, process_maps_t *maps) {
    process_maps_t loaded = {0};
    char maps_path[64];
    char *line = NULL;
    size_t line_size = 0;
    size_t capacity = 0;
    FILE *stream = NULL;
    int saved_errno;
    int count;

    if (pid <= 0 || maps == NULL) {
        errno = EINVAL;
        return 0;
    }
    count = snprintf(maps_path, sizeof(maps_path), "/proc/%ld/maps",
                     (long)pid);
    if (count < 0 || (size_t)count >= sizeof(maps_path)) {
        errno = ENAMETOOLONG;
        return 0;
    }
    stream = fopen(maps_path, "re");
    if (stream == NULL)
        return 0;

    while (getline(&line, &line_size, stream) >= 0) {
        process_mapping_t mapping = {0};
        uintptr_t start;
        uintptr_t end;
        uint64_t file_offset;
        uint64_t inode;
        int path_offset = 0;
        int fields;
        char *path;
        size_t length;

        fields = sscanf(line,
                        "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNx64
                        " %x:%x %" SCNu64 " %n",
                        &start, &end, mapping.permissions, &file_offset,
                        &mapping.file.device_major,
                        &mapping.file.device_minor, &inode, &path_offset);
        if (fields != 7 || start >= end)
            continue;

        mapping.start = start;
        mapping.end = end;
        mapping.file_offset = file_offset;
        mapping.file.inode = inode;
        path = line + path_offset;
        while (*path == ' ' || *path == '\t')
            path++;
        length = strcspn(path, "\r\n");
        if (length >= sizeof(mapping.path))
            length = sizeof(mapping.path) - 1;
        memcpy(mapping.path, path, length);
        mapping.path[length] = '\0';

        if (!append_mapping(&loaded, &capacity, &mapping))
            goto failure;
    }

    if (ferror(stream))
        goto failure;
    if (fclose(stream) != 0) {
        stream = NULL;
        goto failure;
    }
    stream = NULL;
    free(line);
    process_maps_destroy(maps);
    *maps = loaded;
    return 1;

failure:
    saved_errno = errno != 0 ? errno : EIO;
    if (stream != NULL)
        (void)fclose(stream);
    free(line);
    process_maps_destroy(&loaded);
    errno = saved_errno;
    return 0;
}

void process_maps_destroy(process_maps_t *maps) {
    if (maps == NULL)
        return;
    free(maps->entries);
    maps->entries = NULL;
    maps->count = 0;
}

const process_mapping_t *process_maps_find(const process_maps_t *maps,
                                           uintptr_t address) {
    if (maps == NULL)
        return NULL;
    for (size_t i = 0; i < maps->count; i++) {
        if (address >= maps->entries[i].start &&
            address < maps->entries[i].end)
            return &maps->entries[i];
    }
    return NULL;
}

int process_maps_range_is_readable(const process_maps_t *maps,
                                   uintptr_t address, size_t size) {
    const process_mapping_t *mapping = process_maps_find(maps, address);

    if (!process_mapping_is_readable(mapping) ||
        size > UINTPTR_MAX - address)
        return 0;
    return address + size <= mapping->end;
}

int process_mapping_is_readable(const process_mapping_t *mapping) {
    return mapping != NULL && mapping->permissions[0] == 'r';
}

int process_mapping_is_writable(const process_mapping_t *mapping) {
    return mapping != NULL && mapping->permissions[1] == 'w';
}

int process_mapping_is_executable(const process_mapping_t *mapping) {
    return mapping != NULL && mapping->permissions[2] == 'x';
}

int process_mapping_is_file_backed(const process_mapping_t *mapping) {
    return mapping != NULL && mapping->file.inode != 0 &&
           mapping->path[0] == '/';
}

int process_mapping_is_file_backed_executable(
    const process_mapping_t *mapping) {
    return process_mapping_is_file_backed(mapping) &&
           process_mapping_is_executable(mapping);
}

int process_mapping_matches_file_id(const process_mapping_t *mapping,
                                    const process_file_id_t *file) {
    return mapping != NULL && file != NULL && mapping->file.inode != 0 &&
           file->inode != 0 &&
           mapping->file.device_major == file->device_major &&
           mapping->file.device_minor == file->device_minor &&
           mapping->file.inode == file->inode;
}

int process_mappings_same_file_and_path(const process_mapping_t *left,
                                        const process_mapping_t *right) {
    return left != NULL && right != NULL &&
           process_mapping_matches_file_id(left, &right->file) &&
           strcmp(left->path, right->path) == 0;
}
