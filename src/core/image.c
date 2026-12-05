#include "core/image.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int flat_image_source_open(flat_image_source_t *source, const char *path,
                           size_t maximum_size) {
    struct stat status;
    int descriptor;
    int saved_errno;

    if (source == NULL || path == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (source->descriptor >= 0) {
        errno = EBUSY;
        return 0;
    }
    source->descriptor = -1;
    source->size = 0;

    descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (descriptor < 0)
        return 0;
    if (fstat(descriptor, &status) != 0)
        goto failure;
    if (!S_ISREG(status.st_mode) || status.st_size <= 0) {
        errno = ENOEXEC;
        goto failure;
    }
    if ((uintmax_t)status.st_size > SIZE_MAX ||
        (uintmax_t)status.st_size > maximum_size) {
        errno = EFBIG;
        goto failure;
    }

    source->descriptor = descriptor;
    source->size = (size_t)status.st_size;
    return 1;

failure:
    saved_errno = errno;
    (void)close(descriptor);
    errno = saved_errno;
    return 0;
}

int flat_image_source_read(const flat_image_source_t *source,
                           void *destination, size_t capacity) {
    unsigned char *output = destination;
    size_t offset = 0;

    if (source == NULL || source->descriptor < 0 || destination == NULL) {
        errno = EINVAL;
        return 0;
    }
    if (capacity < source->size) {
        errno = ENOBUFS;
        return 0;
    }

    while (offset < source->size) {
        size_t request = source->size - offset;
        ssize_t count;

        if (request > (size_t)SSIZE_MAX)
            request = (size_t)SSIZE_MAX;
        count = read(source->descriptor, output + offset, request);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        if (count == 0) {
            errno = EIO;
            return 0;
        }
        offset += (size_t)count;
    }

    if (source->size >= SELFMAG &&
        memcmp(destination, ELFMAG, SELFMAG) == 0) {
        errno = ENOEXEC;
        return 0;
    }
    return 1;
}

int flat_image_source_close(flat_image_source_t *source) {
    int descriptor;

    if (source == NULL) {
        errno = EINVAL;
        return 0;
    }
    descriptor = source->descriptor;
    source->descriptor = -1;
    source->size = 0;
    if (descriptor < 0)
        return 1;
    return close(descriptor) == 0;
}
