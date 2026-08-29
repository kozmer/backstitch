#include "unwind/eh_frame_internal.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* bound allocation and parser work for untrusted unwind metadata. */
#define EH_FRAME_MAX_RECORD_SIZE (1024U * 1024U)
#define EH_FRAME_MAX_DECODED_SIZE (64U * 1024U * 1024U)
#define EH_FRAME_MAX_FDE_COUNT (1024U * 1024U)
#define EH_FRAME_MAX_CFI_STATE_DEPTH 64U
#define EH_FRAME_AMD64_RBP_REGISTER 6U
#define EH_FRAME_AMD64_RIP_REGISTER 16U

/*
 * this is not a general dwarf interpreter. it tracks only the rules needed to
 * prove a conventional rbp frame. other register rules and expression bodies
 * are consumed but never make a row compatible. DW_CFA_set_loc and unknown
 * opcodes are rejected.
 * cie versions 1, 3, and 4 are accepted for the amd64 address size and a zero
 * segment size. empty augmentations and `z` augmentations containing L, P, R,
 * or S are supported; legacy `eh` and unknown augmentation characters are
 * rejected, and signal-frame fdes are skipped.
 */
#define DW_CFA_NOP 0x00U
#define DW_CFA_SET_LOC 0x01U
#define DW_CFA_ADVANCE_LOC1 0x02U
#define DW_CFA_ADVANCE_LOC2 0x03U
#define DW_CFA_ADVANCE_LOC4 0x04U
#define DW_CFA_OFFSET_EXTENDED 0x05U
#define DW_CFA_RESTORE_EXTENDED 0x06U
#define DW_CFA_UNDEFINED 0x07U
#define DW_CFA_SAME_VALUE 0x08U
#define DW_CFA_REGISTER 0x09U
#define DW_CFA_REMEMBER_STATE 0x0aU
#define DW_CFA_RESTORE_STATE 0x0bU
#define DW_CFA_DEF_CFA 0x0cU
#define DW_CFA_DEF_CFA_REGISTER 0x0dU
#define DW_CFA_DEF_CFA_OFFSET 0x0eU
#define DW_CFA_DEF_CFA_EXPRESSION 0x0fU
#define DW_CFA_EXPRESSION 0x10U
#define DW_CFA_OFFSET_EXTENDED_SF 0x11U
#define DW_CFA_DEF_CFA_SF 0x12U
#define DW_CFA_DEF_CFA_OFFSET_SF 0x13U
#define DW_CFA_VAL_OFFSET 0x14U
#define DW_CFA_VAL_OFFSET_SF 0x15U
#define DW_CFA_VAL_EXPRESSION 0x16U
#define DW_CFA_GNU_ARGS_SIZE 0x2eU
#define DW_CFA_PRIMARY_MASK 0xc0U
#define DW_CFA_PRIMARY_OPERAND_MASK 0x3fU
#define DW_CFA_ADVANCE_LOC 0x40U
#define DW_CFA_OFFSET 0x80U
#define DW_CFA_RESTORE 0xc0U

struct eh_table_entry {
    uintptr_t initial_location;
    uintptr_t fde_address;
};

typedef enum register_rule_kind {
    REGISTER_RULE_UNDEFINED,
    REGISTER_RULE_SAME_VALUE,
    REGISTER_RULE_OFFSET,
    REGISTER_RULE_OTHER,
} register_rule_kind_t;

typedef struct register_rule {
    register_rule_kind_t kind;
    int64_t offset;
} register_rule_t;

typedef enum cfa_rule_kind {
    CFA_RULE_UNDEFINED,
    CFA_RULE_REGISTER_OFFSET,
    CFA_RULE_EXPRESSION,
} cfa_rule_kind_t;

typedef struct cfi_state {
    cfa_rule_kind_t cfa_kind;
    uint64_t cfa_register;
    int64_t cfa_offset;
    register_rule_t rbp;
    register_rule_t return_address;
} cfi_state_t;

typedef struct cie_info {
    uintptr_t address;
    uint64_t code_alignment;
    int64_t data_alignment;
    uint64_t return_register;
    uint8_t fde_encoding;
    uint8_t address_size;
    int has_z_augmentation;
    int signal_frame;
    cfi_state_t initial_state;
} cie_info_t;

struct cached_cie {
    uintptr_t address;
    cie_info_t info;
};

typedef struct eh_record {
    uintptr_t address;
    unsigned char *bytes;
    size_t size;
    size_t length_field_size;
    size_t id_size;
} eh_record_t;

static int multiply_signed(int64_t left, int64_t right,
                           int64_t *result) {
    if (left == 0 || right == 0) {
        *result = 0;
        return 1;
    }
    if ((left == -1 && right == INT64_MIN) ||
        (right == -1 && left == INT64_MIN))
        return 0;
    if (left > 0) {
        if ((right > 0 && left > INT64_MAX / right) ||
            (right < 0 && right < INT64_MIN / left))
            return 0;
    } else {
        if ((right > 0 && left < INT64_MIN / right) ||
            (right < 0 && left < INT64_MAX / right))
            return 0;
    }
    *result = left * right;
    return 1;
}

static int multiply_unsigned_signed(uint64_t left, int64_t right,
                                    int64_t *result) {
    if (left > INT64_MAX)
        return 0;
    return multiply_signed((int64_t)left, right, result);
}

static void free_record(eh_record_t *record) {
    if (record == NULL)
        return;
    free(record->bytes);
    memset(record, 0, sizeof(*record));
}

static int read_record(const eh_frame_image_t *image, uintptr_t address,
                       eh_record_t *record) {
    unsigned char prefix[12];
    uint64_t content_size;
    size_t total_size;
    size_t length_field_size;
    size_t id_size;

    memset(record, 0, sizeof(*record));
    if (!unwind_image_cache_read(&image->cache, address, prefix, 4))
        return 0;
    if (eh_frame_read_u32(prefix) == 0 ||
        eh_frame_read_u32(prefix) == UINT32_MAX) {
        if (eh_frame_read_u32(prefix) == 0)
            return 0;
        if (!unwind_image_cache_read(&image->cache, address, prefix,
                                     sizeof(prefix)))
            return 0;
        content_size = eh_frame_read_u64(prefix + 4);
        length_field_size = 12;
        id_size = 8;
    } else {
        content_size = eh_frame_read_u32(prefix);
        length_field_size = 4;
        id_size = 4;
    }
    if (content_size < id_size ||
        content_size > EH_FRAME_MAX_RECORD_SIZE ||
        content_size > SIZE_MAX ||
        !unwind_checked_size_add(length_field_size,
                                 (size_t)content_size, &total_size) ||
        total_size - 1U > UINTPTR_MAX - address) {
        errno = ENOEXEC;
        return 0;
    }
    record->bytes = malloc(total_size);
    if (record->bytes == NULL)
        return 0;
    if (!unwind_image_cache_read(&image->cache, address, record->bytes,
                                 total_size)) {
        free_record(record);
        return 0;
    }
    record->address = address;
    record->size = total_size;
    record->length_field_size = length_field_size;
    record->id_size = id_size;
    return 1;
}

static int account_record(eh_frame_image_t *image, size_t size) {
    if (size > EH_FRAME_MAX_DECODED_SIZE -
                   image->decoded_record_bytes) {
        errno = EFBIG;
        return 0;
    }
    image->decoded_record_bytes += size;
    return 1;
}

static int parse_header(eh_frame_image_t *image) {
    byte_cursor_t cursor = {
        .bytes = image->cache.metadata,
        .size = image->cache.metadata_size,
        .address = image->cache.metadata_address,
    };
    const unsigned char *fixed;
    uint8_t eh_frame_encoding;
    uint8_t count_encoding;
    uint8_t table_encoding;
    uintptr_t previous_location = 0;
    size_t table_count;

    if (!eh_frame_cursor_take(&cursor, 4, &fixed) || fixed[0] != 1)
        return 0;
    eh_frame_encoding = fixed[1];
    count_encoding = fixed[2];
    table_encoding = fixed[3];
    if (eh_frame_encoding == DW_EH_PE_OMIT ||
        count_encoding == DW_EH_PE_OMIT ||
        table_encoding == DW_EH_PE_OMIT ||
        !eh_frame_cursor_encoded_address(
            &image->cache, &cursor, eh_frame_encoding,
            image->cache.metadata_address, 1,
            &image->eh_frame_address) ||
        image->eh_frame_address == 0 ||
        !eh_frame_cursor_encoded_count(&cursor, count_encoding,
                                       &table_count) ||
        table_count == 0 || table_count > EH_FRAME_MAX_FDE_COUNT)
        return 0;
    if (cursor.offset > cursor.size ||
        table_count > (cursor.size - cursor.offset) / 2U)
        return 0;

    image->table = calloc(table_count, sizeof(*image->table));
    if (image->table == NULL)
        return 0;
    image->table_count = table_count;
    for (size_t i = 0; i < table_count; i++) {
        eh_table_entry_t *entry = &image->table[i];

        if (!eh_frame_cursor_encoded_address(
                &image->cache, &cursor, table_encoding,
                image->cache.metadata_address, 1,
                &entry->initial_location) ||
            !eh_frame_cursor_encoded_address(
                &image->cache, &cursor, table_encoding,
                image->cache.metadata_address, 1,
                &entry->fde_address) ||
            !unwind_image_cache_contains_executable_pc(
                &image->cache, entry->initial_location) ||
            entry->fde_address < image->eh_frame_address ||
            (i != 0 && entry->initial_location <= previous_location))
            return 0;
        previous_location = entry->initial_location;
    }
    return 1;
}

static int append_compatible_range(eh_frame_image_t *image,
                                   uintptr_t start, uintptr_t end) {
    compatible_range_t *ranges;
    size_t capacity;

    if (start >= end || unwind_image_cache_executable_bytes(
                            &image->cache, start, end) == NULL)
        return 1;
    if (image->compatible_count == image->compatible_capacity) {
        if (image->compatible_capacity == 0)
            capacity = 256;
        else if (!unwind_checked_size_multiply(
                     image->compatible_capacity, 2, &capacity))
            return 0;
        if (capacity > EH_FRAME_MAX_FDE_COUNT * 16U) {
            errno = EFBIG;
            return 0;
        }
        ranges = realloc(image->compatible,
                         capacity * sizeof(*image->compatible));
        if (ranges == NULL)
            return 0;
        image->compatible = ranges;
        image->compatible_capacity = capacity;
    }
    image->compatible[image->compatible_count++] =
        (compatible_range_t){.start = start, .end = end};
    return 1;
}

static int compatible_state(const cfi_state_t *state) {
    return state->cfa_kind == CFA_RULE_REGISTER_OFFSET &&
           state->cfa_register == EH_FRAME_AMD64_RBP_REGISTER &&
           state->cfa_offset == 16 &&
           state->rbp.kind == REGISTER_RULE_OFFSET &&
           state->rbp.offset == -16 &&
           state->return_address.kind == REGISTER_RULE_OFFSET &&
           state->return_address.offset == -8;
}

static register_rule_t *tracked_register(cfi_state_t *state,
                                         uint64_t register_number,
                                         uint64_t return_register) {
    if (register_number == EH_FRAME_AMD64_RBP_REGISTER)
        return &state->rbp;
    if (register_number == return_register)
        return &state->return_address;
    return NULL;
}

static const register_rule_t *initial_register(
    const cfi_state_t *initial, uint64_t register_number,
    uint64_t return_register) {
    if (register_number == EH_FRAME_AMD64_RBP_REGISTER)
        return &initial->rbp;
    if (register_number == return_register)
        return &initial->return_address;
    return NULL;
}

static int multiply_u64(uint64_t left, uint64_t right,
                        uint64_t *result) {
    if (left != 0 && right > UINT64_MAX / left)
        return 0;
    *result = left * right;
    return 1;
}

static int advance_location(uintptr_t *location, uintptr_t end,
                            uint64_t units, uint64_t alignment,
                            uintptr_t *next) {
    uint64_t distance;

    if (!multiply_u64(units, alignment, &distance) ||
        distance > UINTPTR_MAX - *location) {
        return 0;
    }
    *next = *location + (uintptr_t)distance;
    return *next >= *location && *next <= end;
}

static int skip_expression(byte_cursor_t *cursor) {
    const unsigned char *unused;
    uint64_t size;

    return eh_frame_cursor_uleb128(cursor, &size) &&
           size <= SIZE_MAX &&
           eh_frame_cursor_take(cursor, (size_t)size, &unused);
}

static void set_rule(register_rule_t *rule,
                     register_rule_kind_t kind, int64_t offset) {
    if (rule == NULL)
        return;
    rule->kind = kind;
    rule->offset = offset;
}

static int execute_cfi(eh_frame_image_t *image, byte_cursor_t *cursor,
                       cfi_state_t *state, const cfi_state_t *initial,
                       uint64_t code_alignment, int64_t data_alignment,
                       uint64_t return_register, uintptr_t start,
                       uintptr_t end, int emit_ranges) {
    cfi_state_t saved[EH_FRAME_MAX_CFI_STATE_DEPTH];
    size_t saved_count = 0;
    uintptr_t location = start;

    while (cursor->offset < cursor->size) {
        uint8_t opcode;
        uint8_t primary;
        uint64_t first;
        uint64_t second;
        int64_t signed_operand;
        int64_t offset;
        register_rule_t *rule;
        const register_rule_t *initial_rule;
        uintptr_t next;

        if (!eh_frame_cursor_u8(cursor, &opcode))
            return 0;
        primary = opcode & DW_CFA_PRIMARY_MASK;
        if (primary == DW_CFA_ADVANCE_LOC) {
            if (!emit_ranges ||
                !advance_location(&location, end,
                                  opcode & DW_CFA_PRIMARY_OPERAND_MASK,
                                  code_alignment, &next) ||
                (compatible_state(state) &&
                 !append_compatible_range(image, location, next)))
                return 0;
            location = next;
            continue;
        }
        if (primary == DW_CFA_OFFSET) {
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                !multiply_unsigned_signed(first, data_alignment,
                                          &offset))
                return 0;
            rule = tracked_register(
                state, opcode & DW_CFA_PRIMARY_OPERAND_MASK,
                return_register);
            set_rule(rule, REGISTER_RULE_OFFSET, offset);
            continue;
        }
        if (primary == DW_CFA_RESTORE) {
            uint64_t register_number =
                opcode & DW_CFA_PRIMARY_OPERAND_MASK;

            rule = tracked_register(state, register_number,
                                    return_register);
            initial_rule = initial_register(initial, register_number,
                                            return_register);
            if (rule != NULL && initial_rule != NULL)
                *rule = *initial_rule;
            continue;
        }

        switch (opcode) {
        case DW_CFA_NOP:
            break;
        case DW_CFA_SET_LOC:
            return 0;
        case DW_CFA_ADVANCE_LOC1: {
            uint8_t units;

            if (!emit_ranges || !eh_frame_cursor_u8(cursor, &units) ||
                !advance_location(&location, end, units,
                                  code_alignment, &next) ||
                (compatible_state(state) &&
                 !append_compatible_range(image, location, next)))
                return 0;
            location = next;
            break;
        }
        case DW_CFA_ADVANCE_LOC2: {
            uint16_t units;

            if (!emit_ranges || !eh_frame_cursor_u16(cursor, &units) ||
                !advance_location(&location, end, units,
                                  code_alignment, &next) ||
                (compatible_state(state) &&
                 !append_compatible_range(image, location, next)))
                return 0;
            location = next;
            break;
        }
        case DW_CFA_ADVANCE_LOC4: {
            uint32_t units;

            if (!emit_ranges || !eh_frame_cursor_u32(cursor, &units) ||
                !advance_location(&location, end, units,
                                  code_alignment, &next) ||
                (compatible_state(state) &&
                 !append_compatible_range(image, location, next)))
                return 0;
            location = next;
            break;
        }
        case DW_CFA_OFFSET_EXTENDED:
        case DW_CFA_OFFSET_EXTENDED_SF:
            if (!eh_frame_cursor_uleb128(cursor, &first))
                return 0;
            if (opcode == DW_CFA_OFFSET_EXTENDED) {
                if (!eh_frame_cursor_uleb128(cursor, &second) ||
                    !multiply_unsigned_signed(second, data_alignment,
                                              &offset))
                    return 0;
            } else if (!eh_frame_cursor_sleb128(cursor,
                                                &signed_operand) ||
                       !multiply_signed(signed_operand, data_alignment,
                                        &offset)) {
                return 0;
            }
            rule = tracked_register(state, first, return_register);
            set_rule(rule, REGISTER_RULE_OFFSET, offset);
            break;
        case DW_CFA_RESTORE_EXTENDED:
            if (!eh_frame_cursor_uleb128(cursor, &first))
                return 0;
            rule = tracked_register(state, first, return_register);
            initial_rule = initial_register(initial, first,
                                            return_register);
            if (rule != NULL && initial_rule != NULL)
                *rule = *initial_rule;
            break;
        case DW_CFA_UNDEFINED:
        case DW_CFA_SAME_VALUE:
            if (!eh_frame_cursor_uleb128(cursor, &first))
                return 0;
            rule = tracked_register(state, first, return_register);
            set_rule(rule,
                     opcode == DW_CFA_UNDEFINED
                         ? REGISTER_RULE_UNDEFINED
                         : REGISTER_RULE_SAME_VALUE,
                     0);
            break;
        case DW_CFA_REGISTER:
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                !eh_frame_cursor_uleb128(cursor, &second))
                return 0;
            rule = tracked_register(state, first, return_register);
            set_rule(rule, REGISTER_RULE_OTHER, 0);
            break;
        case DW_CFA_REMEMBER_STATE:
            if (saved_count == EH_FRAME_MAX_CFI_STATE_DEPTH)
                return 0;
            saved[saved_count++] = *state;
            break;
        case DW_CFA_RESTORE_STATE:
            if (saved_count == 0)
                return 0;
            *state = saved[--saved_count];
            break;
        case DW_CFA_DEF_CFA:
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                !eh_frame_cursor_uleb128(cursor, &second) ||
                second > INT64_MAX)
                return 0;
            state->cfa_kind = CFA_RULE_REGISTER_OFFSET;
            state->cfa_register = first;
            state->cfa_offset = (int64_t)second;
            break;
        case DW_CFA_DEF_CFA_REGISTER:
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                state->cfa_kind != CFA_RULE_REGISTER_OFFSET)
                return 0;
            state->cfa_register = first;
            break;
        case DW_CFA_DEF_CFA_OFFSET:
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                first > INT64_MAX ||
                state->cfa_kind != CFA_RULE_REGISTER_OFFSET)
                return 0;
            state->cfa_offset = (int64_t)first;
            break;
        case DW_CFA_DEF_CFA_EXPRESSION:
            if (!skip_expression(cursor))
                return 0;
            state->cfa_kind = CFA_RULE_EXPRESSION;
            break;
        case DW_CFA_EXPRESSION:
        case DW_CFA_VAL_EXPRESSION:
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                !skip_expression(cursor))
                return 0;
            rule = tracked_register(state, first, return_register);
            set_rule(rule, REGISTER_RULE_OTHER, 0);
            break;
        case DW_CFA_DEF_CFA_SF:
            if (!eh_frame_cursor_uleb128(cursor, &first) ||
                !eh_frame_cursor_sleb128(cursor, &signed_operand) ||
                !multiply_signed(signed_operand, data_alignment,
                                 &offset))
                return 0;
            state->cfa_kind = CFA_RULE_REGISTER_OFFSET;
            state->cfa_register = first;
            state->cfa_offset = offset;
            break;
        case DW_CFA_DEF_CFA_OFFSET_SF:
            if (!eh_frame_cursor_sleb128(cursor, &signed_operand) ||
                !multiply_signed(signed_operand, data_alignment,
                                 &offset) ||
                state->cfa_kind != CFA_RULE_REGISTER_OFFSET)
                return 0;
            state->cfa_offset = offset;
            break;
        case DW_CFA_VAL_OFFSET:
        case DW_CFA_VAL_OFFSET_SF:
            if (!eh_frame_cursor_uleb128(cursor, &first))
                return 0;
            if (opcode == DW_CFA_VAL_OFFSET) {
                if (!eh_frame_cursor_uleb128(cursor, &second) ||
                    !multiply_unsigned_signed(second, data_alignment,
                                              &offset))
                    return 0;
            } else if (!eh_frame_cursor_sleb128(cursor,
                                                &signed_operand) ||
                       !multiply_signed(signed_operand, data_alignment,
                                        &offset)) {
                return 0;
            }
            rule = tracked_register(state, first, return_register);
            set_rule(rule, REGISTER_RULE_OTHER, 0);
            break;
        case DW_CFA_GNU_ARGS_SIZE:
            if (!eh_frame_cursor_uleb128(cursor, &first))
                return 0;
            break;
        default:
            return 0;
        }
    }

    if (saved_count != 0)
        return 0;
    if (emit_ranges && compatible_state(state) &&
        !append_compatible_range(image, location, end))
        return 0;
    return 1;
}

static int cie_id_is_zero(const eh_record_t *record) {
    size_t id_offset = record->length_field_size;

    if (record->id_size == 4)
        return eh_frame_read_u32(record->bytes + id_offset) == 0;
    return eh_frame_read_u64(record->bytes + id_offset) == 0;
}

static int parse_cie_record(eh_frame_image_t *image,
                            const eh_record_t *record,
                            cie_info_t *cie) {
    byte_cursor_t cursor = {
        .bytes = record->bytes,
        .size = record->size,
        .offset = record->length_field_size + record->id_size,
        .address = record->address,
    };
    cfi_state_t default_state = {
        .cfa_kind = CFA_RULE_UNDEFINED,
        .rbp = {.kind = REGISTER_RULE_SAME_VALUE},
        .return_address = {.kind = REGISTER_RULE_SAME_VALUE},
    };
    cfi_state_t initial_state = default_state;
    const unsigned char *terminator;
    const char *augmentation;
    size_t augmentation_size;
    size_t augmentation_end;
    uint64_t code_alignment;
    int64_t data_alignment;
    uint64_t return_register;
    uint8_t version;
    uint8_t address_size = EH_FRAME_AMD64_ADDRESS_SIZE;
    uint8_t segment_size = 0;
    uint8_t fde_encoding = DW_EH_PE_ABSPTR;
    int has_z_augmentation;
    int signal_frame = 0;

    if (!cie_id_is_zero(record) ||
        !eh_frame_cursor_u8(&cursor, &version) ||
        (version != 1 && version != 3 && version != 4))
        return 0;

    terminator = memchr(cursor.bytes + cursor.offset, '\0',
                        cursor.size - cursor.offset);
    if (terminator == NULL)
        return 0;
    augmentation = (const char *)cursor.bytes + cursor.offset;
    augmentation_size =
        (size_t)(terminator - (cursor.bytes + cursor.offset));
    cursor.offset += augmentation_size + 1U;
    if (augmentation_size >= 2 && augmentation[0] == 'e' &&
        augmentation[1] == 'h')
        return 0;

    if (version == 4) {
        if (!eh_frame_cursor_u8(&cursor, &address_size) ||
            !eh_frame_cursor_u8(&cursor, &segment_size) ||
            address_size != EH_FRAME_AMD64_ADDRESS_SIZE ||
            segment_size != 0)
            return 0;
    }
    if (!eh_frame_cursor_uleb128(&cursor, &code_alignment) ||
        !eh_frame_cursor_sleb128(&cursor, &data_alignment) ||
        code_alignment == 0 || data_alignment == 0)
        return 0;
    if (version == 1) {
        uint8_t return_byte;

        if (!eh_frame_cursor_u8(&cursor, &return_byte))
            return 0;
        return_register = return_byte;
    } else if (!eh_frame_cursor_uleb128(&cursor, &return_register)) {
        return 0;
    }
    if (return_register != EH_FRAME_AMD64_RIP_REGISTER)
        return 0;

    has_z_augmentation = augmentation_size != 0 && augmentation[0] == 'z';
    if (has_z_augmentation) {
        uint64_t augmentation_length;

        if (!eh_frame_cursor_uleb128(&cursor,
                                     &augmentation_length) ||
            augmentation_length > SIZE_MAX ||
            !unwind_checked_size_add(cursor.offset,
                                     (size_t)augmentation_length,
                                     &augmentation_end) ||
            augmentation_end > cursor.size)
            return 0;

        for (size_t i = 1; i < augmentation_size; i++) {
            uint8_t encoding;

            switch (augmentation[i]) {
            case 'L':
                if (!eh_frame_cursor_u8(&cursor, &encoding))
                    return 0;
                break;
            case 'P':
                if (!eh_frame_cursor_u8(&cursor, &encoding) ||
                    !eh_frame_cursor_skip_encoded(&cursor, encoding))
                    return 0;
                break;
            case 'R':
                if (!eh_frame_cursor_u8(&cursor, &fde_encoding) ||
                    fde_encoding == DW_EH_PE_OMIT ||
                    ((fde_encoding & DW_EH_PE_APPLICATION_MASK) != 0 &&
                     (fde_encoding & DW_EH_PE_APPLICATION_MASK) !=
                         DW_EH_PE_PCREL))
                    return 0;
                break;
            case 'S':
                signal_frame = 1;
                break;
            default:
                return 0;
            }
            if (cursor.offset > augmentation_end)
                return 0;
        }
        cursor.offset = augmentation_end;
    } else if (augmentation_size != 0) {
        return 0;
    }

    if (!execute_cfi(image, &cursor, &initial_state, &default_state,
                     code_alignment, data_alignment, return_register,
                     0, 0, 0))
        return 0;

    *cie = (cie_info_t){
        .address = record->address,
        .code_alignment = code_alignment,
        .data_alignment = data_alignment,
        .return_register = return_register,
        .fde_encoding = fde_encoding,
        .address_size = address_size,
        .has_z_augmentation = has_z_augmentation,
        .signal_frame = signal_frame,
        .initial_state = initial_state,
    };
    return 1;
}

static int cache_cie(eh_frame_image_t *image, uintptr_t address,
                     cie_info_t *result) {
    eh_record_t record;
    cached_cie_t *cies;
    cie_info_t cie;
    size_t capacity;

    for (size_t i = 0; i < image->cie_count; i++) {
        if (image->cies[i].address == address) {
            *result = image->cies[i].info;
            return 1;
        }
    }
    if (!read_record(image, address, &record))
        return -1;
    if (!account_record(image, record.size)) {
        free_record(&record);
        return -1;
    }
    if (!parse_cie_record(image, &record, &cie)) {
        free_record(&record);
        return 0;
    }
    free_record(&record);

    if (image->cie_count == image->cie_capacity) {
        capacity = image->cie_capacity == 0 ? 8 : image->cie_capacity * 2U;
        if (capacity < image->cie_capacity ||
            capacity > EH_FRAME_MAX_FDE_COUNT) {
            errno = EFBIG;
            return -1;
        }
        cies = realloc(image->cies, capacity * sizeof(*image->cies));
        if (cies == NULL)
            return -1;
        image->cies = cies;
        image->cie_capacity = capacity;
    }
    image->cies[image->cie_count++] =
        (cached_cie_t){.address = address, .info = cie};
    *result = cie;
    return 1;
}

static int fde_cie_address(const eh_record_t *record,
                           uintptr_t *cie_address) {
    size_t id_offset = record->length_field_size;
    uintptr_t field_address;
    uint64_t distance;

    if (id_offset > UINTPTR_MAX - record->address)
        return 0;
    field_address = record->address + id_offset;
    if (record->id_size == 4)
        distance = eh_frame_read_u32(record->bytes + id_offset);
    else
        distance = eh_frame_read_u64(record->bytes + id_offset);
    if (distance == 0 || distance > field_address)
        return 0;
    *cie_address = field_address - (uintptr_t)distance;
    return *cie_address < record->address;
}

static int parse_fde(eh_frame_image_t *image,
                     const eh_table_entry_t *table_entry,
                     uintptr_t next_initial_location) {
    eh_record_t record;
    byte_cursor_t cursor;
    cie_info_t cie;
    cfi_state_t state;
    uintptr_t cie_address;
    uintptr_t start;
    uintptr_t range;
    uintptr_t end;
    size_t saved_range_count = image->compatible_count;
    int cie_status;
    int status = 0;

    if (!read_record(image, table_entry->fde_address, &record))
        return -1;
    if (!account_record(image, record.size)) {
        free_record(&record);
        return -1;
    }
    if (!fde_cie_address(&record, &cie_address))
        goto out;
    if (cie_address < image->eh_frame_address)
        goto out;
    cie_status = cache_cie(image, cie_address, &cie);
    if (cie_status < 0) {
        status = -1;
        goto out;
    }
    if (cie_status == 0 || cie.signal_frame)
        goto out;

    cursor = (byte_cursor_t){
        .bytes = record.bytes,
        .size = record.size,
        .offset = record.length_field_size + record.id_size,
        .address = record.address,
    };
    if (!eh_frame_cursor_encoded_address(
            &image->cache, &cursor, cie.fde_encoding, 0, 1, &start) ||
        !eh_frame_cursor_encoded_range(&cursor, cie.fde_encoding,
                                       &range) ||
        start != table_entry->initial_location ||
        range > UINTPTR_MAX - start)
        goto out;
    end = start + range;
    if ((next_initial_location != 0 && end > next_initial_location) ||
        unwind_image_cache_executable_bytes(
            &image->cache, start, end) == NULL)
        goto out;

    if (cie.has_z_augmentation) {
        uint64_t augmentation_length;
        const unsigned char *unused;

        if (!eh_frame_cursor_uleb128(&cursor,
                                     &augmentation_length) ||
            augmentation_length > SIZE_MAX ||
            !eh_frame_cursor_take(&cursor,
                                  (size_t)augmentation_length,
                                  &unused))
            goto out;
    }

    state = cie.initial_state;
    errno = 0;
    if (!execute_cfi(image, &cursor, &state, &cie.initial_state,
                     cie.code_alignment, cie.data_alignment,
                     cie.return_register, start, end, 1)) {
        image->compatible_count = saved_range_count;
        if (errno == ENOMEM || errno == EFBIG)
            status = -1;
        goto out;
    }
    status = 1;

out:
    free_record(&record);
    return status;
}

static int decode_fdes(eh_frame_image_t *image) {
    for (size_t i = 0; i < image->table_count; i++) {
        uintptr_t next = i + 1U < image->table_count
                             ? image->table[i + 1U].initial_location
                             : 0;
        int status = parse_fde(image, &image->table[i], next);

        if (status < 0)
            return 0;
    }
    return 1;
}

eh_frame_parse_result_t eh_frame_parse_image(eh_frame_image_t *image) {
    if (!parse_header(image))
        return EH_FRAME_PARSE_HEADER_FAILURE;
    if (!decode_fdes(image))
        return EH_FRAME_PARSE_RECORD_FAILURE;
    return EH_FRAME_PARSE_SUCCESS;
}
