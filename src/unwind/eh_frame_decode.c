#include "unwind/eh_frame_internal.h"

#include <string.h>

typedef struct encoded_scalar {
    uint64_t unsigned_value;
    int64_t signed_value;
    int is_signed;
} encoded_scalar_t;

static uint16_t read_u16(const unsigned char *bytes) {
    uint16_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

uint32_t eh_frame_read_u32(const unsigned char *bytes) {
    uint32_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

uint64_t eh_frame_read_u64(const unsigned char *bytes) {
    uint64_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static int16_t read_i16(const unsigned char *bytes) {
    int16_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static int32_t read_i32(const unsigned char *bytes) {
    int32_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

static int64_t read_i64(const unsigned char *bytes) {
    int64_t value;

    memcpy(&value, bytes, sizeof(value));
    return value;
}

int eh_frame_cursor_take(byte_cursor_t *cursor, size_t size,
                         const unsigned char **result) {
    if (cursor->offset > cursor->size ||
        size > cursor->size - cursor->offset)
        return 0;
    *result = cursor->bytes + cursor->offset;
    cursor->offset += size;
    return 1;
}

static int cursor_address(const byte_cursor_t *cursor,
                          uintptr_t *address) {
    return cursor->offset <= UINTPTR_MAX - cursor->address &&
           ((*address = cursor->address + cursor->offset), 1);
}

int eh_frame_cursor_u8(byte_cursor_t *cursor, uint8_t *value) {
    const unsigned char *bytes;

    if (!eh_frame_cursor_take(cursor, 1, &bytes))
        return 0;
    *value = bytes[0];
    return 1;
}

int eh_frame_cursor_u16(byte_cursor_t *cursor, uint16_t *value) {
    const unsigned char *bytes;

    if (!eh_frame_cursor_take(cursor, 2, &bytes))
        return 0;
    *value = read_u16(bytes);
    return 1;
}

int eh_frame_cursor_u32(byte_cursor_t *cursor, uint32_t *value) {
    const unsigned char *bytes;

    if (!eh_frame_cursor_take(cursor, 4, &bytes))
        return 0;
    *value = eh_frame_read_u32(bytes);
    return 1;
}

int eh_frame_cursor_uleb128(byte_cursor_t *cursor, uint64_t *value) {
    uint64_t result = 0;
    unsigned int shift = 0;

    for (unsigned int i = 0; i < 10U; i++) {
        uint8_t byte;
        uint64_t payload;

        if (!eh_frame_cursor_u8(cursor, &byte))
            return 0;
        payload = byte & 0x7fU;
        if (shift == 63U) {
            if (payload > 1U)
                return 0;
            result |= payload << 63U;
        } else {
            result |= payload << shift;
        }
        if ((byte & 0x80U) == 0) {
            *value = result;
            return 1;
        }
        shift += 7U;
    }
    return 0;
}

int eh_frame_cursor_sleb128(byte_cursor_t *cursor, int64_t *value) {
    uint64_t result = 0;
    unsigned int shift = 0;

    for (unsigned int i = 0; i < 10U; i++) {
        uint8_t byte;
        uint64_t payload;

        if (!eh_frame_cursor_u8(cursor, &byte))
            return 0;
        payload = byte & 0x7fU;
        if (shift == 63U) {
            if (payload != 0 && payload != 0x7fU)
                return 0;
            if (payload == 0x7fU)
                result |= UINT64_C(1) << 63U;
        } else {
            result |= payload << shift;
        }
        if ((byte & 0x80U) == 0) {
            unsigned int used = shift + 7U;

            if (used < 64U && (byte & 0x40U) != 0)
                result |= UINT64_MAX << used;
            memcpy(value, &result, sizeof(result));
            return 1;
        }
        shift += 7U;
    }
    return 0;
}

static int cursor_scalar(byte_cursor_t *cursor, uint8_t format,
                         encoded_scalar_t *scalar) {
    const unsigned char *bytes;

    memset(scalar, 0, sizeof(*scalar));
    switch (format) {
    case DW_EH_PE_ABSPTR:
        if (!eh_frame_cursor_take(cursor, EH_FRAME_AMD64_ADDRESS_SIZE,
                                  &bytes))
            return 0;
        scalar->unsigned_value = eh_frame_read_u64(bytes);
        return 1;
    case DW_EH_PE_ULEB128:
        return eh_frame_cursor_uleb128(cursor,
                                       &scalar->unsigned_value);
    case DW_EH_PE_UDATA2:
        if (!eh_frame_cursor_take(cursor, 2, &bytes))
            return 0;
        scalar->unsigned_value = read_u16(bytes);
        return 1;
    case DW_EH_PE_UDATA4:
        if (!eh_frame_cursor_take(cursor, 4, &bytes))
            return 0;
        scalar->unsigned_value = eh_frame_read_u32(bytes);
        return 1;
    case DW_EH_PE_UDATA8:
        if (!eh_frame_cursor_take(cursor, 8, &bytes))
            return 0;
        scalar->unsigned_value = eh_frame_read_u64(bytes);
        return 1;
    case DW_EH_PE_SIGNED:
        if (!eh_frame_cursor_take(cursor, EH_FRAME_AMD64_ADDRESS_SIZE,
                                  &bytes))
            return 0;
        scalar->signed_value = read_i64(bytes);
        scalar->is_signed = 1;
        return 1;
    case DW_EH_PE_SLEB128:
        scalar->is_signed = 1;
        return eh_frame_cursor_sleb128(cursor, &scalar->signed_value);
    case DW_EH_PE_SDATA2:
        if (!eh_frame_cursor_take(cursor, 2, &bytes))
            return 0;
        scalar->signed_value = read_i16(bytes);
        scalar->is_signed = 1;
        return 1;
    case DW_EH_PE_SDATA4:
        if (!eh_frame_cursor_take(cursor, 4, &bytes))
            return 0;
        scalar->signed_value = read_i32(bytes);
        scalar->is_signed = 1;
        return 1;
    case DW_EH_PE_SDATA8:
        if (!eh_frame_cursor_take(cursor, 8, &bytes))
            return 0;
        scalar->signed_value = read_i64(bytes);
        scalar->is_signed = 1;
        return 1;
    default:
        return 0;
    }
}

int eh_frame_cursor_encoded_address(
    const unwind_image_cache_t *cache, byte_cursor_t *cursor,
    uint8_t encoding, uintptr_t data_base, int dereference,
    uintptr_t *value) {
    encoded_scalar_t scalar;
    uintptr_t field_address;
    uintptr_t base;
    uint8_t application;

    if (encoding == DW_EH_PE_OMIT ||
        !cursor_address(cursor, &field_address) ||
        !cursor_scalar(cursor, encoding & DW_EH_PE_FORMAT_MASK,
                       &scalar))
        return 0;

    application = encoding & DW_EH_PE_APPLICATION_MASK;
    if (application == 0) {
        if (scalar.is_signed) {
            if (scalar.signed_value < 0)
                return 0;
            *value = (uintptr_t)scalar.signed_value;
        } else {
            if (scalar.unsigned_value > UINTPTR_MAX)
                return 0;
            *value = (uintptr_t)scalar.unsigned_value;
        }
    } else {
        if (application == DW_EH_PE_PCREL)
            base = field_address;
        else if (application == DW_EH_PE_DATAREL)
            base = data_base;
        else
            return 0;

        if (scalar.is_signed) {
            if (!unwind_checked_address_add_signed(
                    base, scalar.signed_value, value))
                return 0;
        } else if (!unwind_checked_address_add_unsigned(
                       base, scalar.unsigned_value, value)) {
            return 0;
        }
    }

    if ((encoding & DW_EH_PE_INDIRECT) != 0) {
        unsigned char bytes[EH_FRAME_AMD64_ADDRESS_SIZE];

        if (!dereference ||
            !unwind_image_cache_read(cache, *value, bytes,
                                     sizeof(bytes)))
            return 0;
        *value = (uintptr_t)eh_frame_read_u64(bytes);
    }
    return 1;
}

int eh_frame_cursor_encoded_count(byte_cursor_t *cursor,
                                  uint8_t encoding, size_t *value) {
    encoded_scalar_t scalar;
    uint64_t unsigned_value;

    if (encoding == DW_EH_PE_OMIT ||
        (encoding & (DW_EH_PE_APPLICATION_MASK | DW_EH_PE_INDIRECT)) !=
            0 ||
        !cursor_scalar(cursor, encoding & DW_EH_PE_FORMAT_MASK,
                       &scalar))
        return 0;
    if (scalar.is_signed) {
        if (scalar.signed_value < 0)
            return 0;
        unsigned_value = (uint64_t)scalar.signed_value;
    } else {
        unsigned_value = scalar.unsigned_value;
    }
    if (unsigned_value > SIZE_MAX)
        return 0;
    *value = (size_t)unsigned_value;
    return 1;
}

int eh_frame_cursor_skip_encoded(byte_cursor_t *cursor,
                                 uint8_t encoding) {
    encoded_scalar_t scalar;

    if (encoding == DW_EH_PE_OMIT ||
        (encoding & DW_EH_PE_APPLICATION_MASK) == DW_EH_PE_ALIGNED)
        return 0;
    return cursor_scalar(cursor, encoding & DW_EH_PE_FORMAT_MASK,
                         &scalar);
}

int eh_frame_cursor_encoded_range(byte_cursor_t *cursor,
                                  uint8_t encoding, uintptr_t *range) {
    encoded_scalar_t scalar;

    if (!cursor_scalar(cursor, encoding & DW_EH_PE_FORMAT_MASK,
                       &scalar))
        return 0;
    if (scalar.is_signed) {
        if (scalar.signed_value <= 0)
            return 0;
        *range = (uintptr_t)scalar.signed_value;
    } else {
        if (scalar.unsigned_value == 0 ||
            scalar.unsigned_value > UINTPTR_MAX)
            return 0;
        *range = (uintptr_t)scalar.unsigned_value;
    }
    return 1;
}
