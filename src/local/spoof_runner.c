#include "local/spoof_runner.h"

#include "core/image.h"

#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct image_mapping {
    void *address;
    size_t size;
} image_mapping_t;

typedef struct workspace_mapping {
    image_mapping_t owned;
    void *address;
    size_t size;
} workspace_mapping_t;

typedef struct thread_run {
    image_mapping_t mapping;
    workspace_mapping_t workspace;
    spoof_config_t config;
    spoof_image_prepare_fn prepare;
    void *prepare_context;
    uintptr_t result;
    int call_errno;
    int prepare_errno;
    int unmap_errno;
    int invoked;
} thread_run_t;

static int request_valid(const spoof_image_run_request_t *request) {
    if (request == NULL || request->path == NULL ||
        request->config == NULL || request->result == NULL ||
        (request->prepare == NULL) != (request->workspace_size == 0) ||
        request->workspace_size > SPOOF_IMAGE_MAX_WORKSPACE_SIZE) {
        errno = EINVAL;
        return 0;
    }
    return 1;
}

static int callback_errno(void) {
    return errno != 0 ? errno : ECANCELED;
}

static int page_aligned_mapping_size(size_t image_size,
                                     size_t *mapping_size) {
    long page_size_long = sysconf(_SC_PAGESIZE);
    size_t page_size;
    size_t page_count;

    if (page_size_long <= 0) {
        errno = ENOTSUP;
        return 0;
    }
    page_size = (size_t)page_size_long;

    page_count = 1U + ((image_size - 1U) / page_size);
    if (page_count > SIZE_MAX / page_size) {
        errno = EFBIG;
        return 0;
    }

    *mapping_size = page_count * page_size;
    return 1;
}

static uintptr_t invoke_spoof(void *mapping, spoof_config_t *config) {
    union {
        void *address;
        spoof_entry_t function;
    } entry = {.address = mapping};

    return entry.function(config);
}

static int map_spoof_image(const char *path, image_mapping_t *image) {
    flat_image_source_t source = FLAT_IMAGE_SOURCE_INIT;
    size_t image_size;
    int saved_errno;

    image->address = MAP_FAILED;
    image->size = 0;

    if (!flat_image_source_open(&source, path, SIZE_MAX))
        return 0;
    image_size = source.size;
    if (!page_aligned_mapping_size(image_size, &image->size))
        goto failure;

    image->address = mmap(NULL, image->size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (image->address == MAP_FAILED)
        goto failure;
    if (!flat_image_source_read(&source, image->address, image->size))
        goto failure;
    if (!flat_image_source_close(&source))
        goto failure;

    if (mprotect(image->address, image->size,
                 PROT_READ | PROT_EXEC) != 0)
        goto failure;
    return 1;

failure:
    saved_errno = errno;
    if (image->address != MAP_FAILED)
        (void)munmap(image->address, image->size);
    (void)flat_image_source_close(&source);
    image->address = MAP_FAILED;
    image->size = 0;
    errno = saved_errno;
    return 0;
}

static int map_workspace(size_t size, workspace_mapping_t *workspace) {
    long page_size_long;
    size_t page_size;
    size_t mapping_size;

    workspace->owned.address = MAP_FAILED;
    workspace->owned.size = 0;
    workspace->address = NULL;
    workspace->size = 0;

    if (size == 0)
        return 1;
    page_size_long = sysconf(_SC_PAGESIZE);
    if (page_size_long <= 0) {
        errno = ENOTSUP;
        return 0;
    }
    page_size = (size_t)page_size_long;
    if (size > SIZE_MAX - page_size) {
        errno = EOVERFLOW;
        return 0;
    }
    mapping_size = page_size + size;
    workspace->owned.address =
        mmap(NULL, mapping_size, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (workspace->owned.address == MAP_FAILED)
        return 0;
    workspace->owned.size = mapping_size;
    if (mprotect(workspace->owned.address, page_size, PROT_NONE) != 0) {
        int saved_errno = errno;

        (void)munmap(workspace->owned.address, workspace->owned.size);
        workspace->owned.address = MAP_FAILED;
        workspace->owned.size = 0;
        errno = saved_errno;
        return 0;
    }
    workspace->address =
        (unsigned char *)workspace->owned.address + page_size;
    workspace->size = size;
    return 1;
}

static int unmap_run_mappings(image_mapping_t *image,
                              workspace_mapping_t *workspace) {
    int unmap_errno = 0;

    if (workspace->owned.address != MAP_FAILED) {
        if (munmap(workspace->owned.address, workspace->owned.size) != 0)
            unmap_errno = errno;
    }
    if (image->address != MAP_FAILED) {
        if (munmap(image->address, image->size) != 0 &&
            unmap_errno == 0)
            unmap_errno = errno;
    }
    if (unmap_errno != 0) {
        errno = unmap_errno;
        return 0;
    }
    return 1;
}

static __attribute__((noinline)) void *thread_run_start(void *argument) {
    thread_run_t *thread_run = argument;

    if (thread_run->prepare != NULL) {
        errno = 0;
        if (!thread_run->prepare(&thread_run->config,
                                 thread_run->workspace.address,
                                 thread_run->workspace.size,
                                 thread_run->prepare_context)) {
            thread_run->prepare_errno = callback_errno();
            goto cleanup;
        }
    }
    thread_run->result =
        invoke_spoof(thread_run->mapping.address, &thread_run->config);
    thread_run->call_errno = errno;
    thread_run->invoked = 1;

cleanup:
    if (!unmap_run_mappings(&thread_run->mapping,
                            &thread_run->workspace))
        thread_run->unmap_errno = errno;

    return thread_run;
}

int spoof_image_run_prepared(const spoof_image_run_request_t *request) {
    image_mapping_t image;
    workspace_mapping_t workspace;
    uintptr_t return_value;
    int saved_errno;

    if (!request_valid(request))
        return 0;
    *request->result = 0;

    if (!map_spoof_image(request->path, &image))
        return 0;
    if (!map_workspace(request->workspace_size, &workspace)) {
        saved_errno = errno;
        (void)unmap_run_mappings(&image, &workspace);
        errno = saved_errno;
        return 0;
    }

    if (request->prepare != NULL) {
        errno = 0;
        if (!request->prepare(request->config, workspace.address,
                              workspace.size,
                              request->prepare_context)) {
            saved_errno = callback_errno();
            (void)unmap_run_mappings(&image, &workspace);
            errno = saved_errno;
            return 0;
        }
    }
    return_value = invoke_spoof(image.address, request->config);
    saved_errno = errno;
    *request->result = return_value;
    if (!unmap_run_mappings(&image, &workspace))
        return 0;
    errno = saved_errno;
    return 1;
}

int spoof_image_run_thread_prepared(
    const spoof_image_run_request_t *request) {
    thread_run_t *thread_run;
    pthread_t thread;
    void *thread_return = NULL;
    int error;

    if (!request_valid(request))
        return 0;
    *request->result = 0;

    thread_run = calloc(1, sizeof(*thread_run));
    if (thread_run == NULL)
        return 0;
    thread_run->workspace.owned.address = MAP_FAILED;
    thread_run->config = *request->config;
    thread_run->prepare = request->prepare;
    thread_run->prepare_context = request->prepare_context;

    if (!map_spoof_image(request->path, &thread_run->mapping)) {
        int saved_errno = errno;

        free(thread_run);
        errno = saved_errno;
        return 0;
    }
    if (!map_workspace(request->workspace_size,
                       &thread_run->workspace)) {
        int saved_errno = errno;

        (void)unmap_run_mappings(&thread_run->mapping,
                                 &thread_run->workspace);
        free(thread_run);
        errno = saved_errno;
        return 0;
    }

    error = pthread_create(&thread, NULL, thread_run_start,
                           thread_run);
    if (error != 0) {
        (void)unmap_run_mappings(&thread_run->mapping,
                                 &thread_run->workspace);
        free(thread_run);
        errno = error;
        return 0;
    }

    error = pthread_join(thread, &thread_return);
    if (error != 0) {
        /* a failed join gives us no safe point at which to free worker state. */
        errno = error;
        return 0;
    }
    if (thread_return != thread_run) {
        free(thread_run);
        errno = EPROTO;
        return 0;
    }

    if (thread_run->prepare_errno != 0) {
        error = thread_run->prepare_errno;
        free(thread_run);
        errno = error;
        return 0;
    }
    if (thread_run->unmap_errno != 0) {
        error = thread_run->unmap_errno;
        free(thread_run);
        errno = error;
        return 0;
    }
    if (!thread_run->invoked) {
        free(thread_run);
        errno = EPROTO;
        return 0;
    }

    *request->config = thread_run->config;
    *request->result = thread_run->result;
    error = thread_run->call_errno;
    free(thread_run);
    errno = error;
    return 1;
}

int spoof_image_run(const char *path, spoof_config_t *config,
                    uintptr_t *result) {
    const spoof_image_run_request_t request = {
        .path = path,
        .config = config,
        .result = result,
    };

    return spoof_image_run_prepared(&request);
}

int spoof_image_run_thread(const char *path, spoof_config_t *config,
                           uintptr_t *result) {
    const spoof_image_run_request_t request = {
        .path = path,
        .config = config,
        .result = result,
    };

    return spoof_image_run_thread_prepared(&request);
}
