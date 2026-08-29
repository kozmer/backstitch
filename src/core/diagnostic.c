#include "core/diagnostic.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>

void backstitch_diagnostic_clear(char *buffer, size_t size) {
    if (buffer != NULL && size != 0)
        buffer[0] = '\0';
}

void backstitch_diagnostic_set(char *buffer, size_t size,
                               const char *format, ...) {
    int saved_errno = errno;
    va_list arguments;

    if (buffer == NULL || size == 0)
        return;
    va_start(arguments, format);
    (void)vsnprintf(buffer, size, format, arguments);
    va_end(arguments);
    buffer[size - 1] = '\0';
    errno = saved_errno;
}
