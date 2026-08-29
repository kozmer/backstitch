#include "cli/options.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

int backstitch_cli_parse_technique(const char *option,
                                   spoof_technique_t *technique) {
    spoof_technique_t parsed;

    if (option == NULL || technique == NULL)
        return 0;
    if (strcmp(option, "--desync") == 0)
        parsed = SPOOF_TECHNIQUE_DESYNC;
    else if (strcmp(option, "--synthetic") == 0)
        parsed = SPOOF_TECHNIQUE_SYNTHETIC;
    else
        return 0;

    *technique = parsed;
    return 1;
}

const char *backstitch_cli_technique_name(spoof_technique_t technique) {
    switch (technique) {
    case SPOOF_TECHNIQUE_DESYNC:
        return "desync";
    case SPOOF_TECHNIQUE_SYNTHETIC:
        return "synthetic";
    case SPOOF_TECHNIQUE_UNSET:
        return NULL;
    }
    return NULL;
}

int backstitch_cli_parse_unwind_format(const char *option,
                                       spoof_unwind_format_t *format) {
    spoof_unwind_format_t parsed;

    if (option == NULL || format == NULL)
        return 0;
    if (strcmp(option, "--sframe") == 0)
        parsed = SPOOF_UNWIND_SFRAME;
    else if (strcmp(option, "--dwarf") == 0)
        parsed = SPOOF_UNWIND_DWARF;
    else
        return 0;

    *format = parsed;
    return 1;
}

const char *backstitch_cli_unwind_format_name(
    spoof_unwind_format_t format) {
    switch (format) {
    case SPOOF_UNWIND_SFRAME:
        return "SFrame v3";
    case SPOOF_UNWIND_DWARF:
        return "DWARF CFI";
    case SPOOF_UNWIND_UNSET:
        return NULL;
    }
    return NULL;
}

int backstitch_cli_parse_leader_tid(const char *text,
                                    pid_t *leader_tid) {
    char *end = NULL;
    long value;

    if (text == NULL || leader_tid == NULL)
        return 0;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value <= 1 ||
        value > INT_MAX)
        return 0;
    *leader_tid = (pid_t)value;
    return 1;
}
