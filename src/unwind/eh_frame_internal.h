#pragma once

/* internal types shared by the gnu eh-frame parser and resolver. */

#include "unwind/image_cache.h"

#include <stddef.h>
#include <stdint.h>

#define EH_FRAME_AMD64_ADDRESS_SIZE 8U

/*
 * supported DW_EH_PE encodings.
 *
 * scalar decoding supports absolute pointers, uleb128/sleb128, and 2-, 4-,
 * or 8-byte signed and unsigned values. address decoding accepts absolute,
 * pc-relative, and data-relative applications; text-relative, function-
 * relative, aligned, and reserved applications are unsupported. indirection
 * is accepted only when the caller explicitly permits an eight-byte read.
 *
 * counts reject application and indirect bits. encoded fde ranges use only
 * the format nibble and must be positive. personality values are skipped, not
 * interpreted: their scalar bytes are consumed while non-aligned application
 * and indirect bits are deliberately ignored.
 */
#define DW_EH_PE_ABSPTR 0x00U
#define DW_EH_PE_ULEB128 0x01U
#define DW_EH_PE_UDATA2 0x02U
#define DW_EH_PE_UDATA4 0x03U
#define DW_EH_PE_UDATA8 0x04U
#define DW_EH_PE_SIGNED 0x08U
#define DW_EH_PE_SLEB128 0x09U
#define DW_EH_PE_SDATA2 0x0aU
#define DW_EH_PE_SDATA4 0x0bU
#define DW_EH_PE_SDATA8 0x0cU
#define DW_EH_PE_PCREL 0x10U
#define DW_EH_PE_TEXTREL 0x20U
#define DW_EH_PE_DATAREL 0x30U
#define DW_EH_PE_FUNCREL 0x40U
#define DW_EH_PE_ALIGNED 0x50U
#define DW_EH_PE_INDIRECT 0x80U
#define DW_EH_PE_OMIT 0xffU
#define DW_EH_PE_FORMAT_MASK 0x0fU
#define DW_EH_PE_APPLICATION_MASK 0x70U

/*
 * cursor over borrowed bytes. `address` corresponds to `bytes[0]`. failed
 * variable-length decodes may consume a prefix.
 */
typedef struct byte_cursor {
    const unsigned char *bytes;
    size_t size;
    size_t offset;
    uintptr_t address;
} byte_cursor_t;

typedef struct eh_table_entry eh_table_entry_t;
typedef struct cached_cie cached_cie_t;

typedef struct compatible_range {
    uintptr_t start;
    uintptr_t end;
} compatible_range_t;

/* state owned by an open resolver. */
typedef struct eh_frame_image {
    unwind_image_cache_t cache;
    uintptr_t eh_frame_address;
    eh_table_entry_t *table;
    size_t table_count;
    compatible_range_t *compatible;
    size_t compatible_count;
    size_t compatible_capacity;
    cached_cie_t *cies;
    size_t cie_count;
    size_t cie_capacity;
    size_t decoded_record_bytes;
} eh_frame_image_t;

typedef enum eh_frame_parse_result {
    EH_FRAME_PARSE_SUCCESS,
    EH_FRAME_PARSE_HEADER_FAILURE,
    EH_FRAME_PARSE_RECORD_FAILURE,
} eh_frame_parse_result_t;

/* unaligned little-endian loads. */
uint32_t eh_frame_read_u32(const unsigned char *bytes);
uint64_t eh_frame_read_u64(const unsigned char *bytes);

/*
 * consume a fixed span. the cursor and result are unchanged if the span does
 * not fit.
 */
int eh_frame_cursor_take(byte_cursor_t *cursor, size_t size,
                         const unsigned char **result);

int eh_frame_cursor_u8(byte_cursor_t *cursor, uint8_t *value);
int eh_frame_cursor_u16(byte_cursor_t *cursor, uint16_t *value);
int eh_frame_cursor_u32(byte_cursor_t *cursor, uint32_t *value);

/* malformed leb128 input may consume a prefix before failure. */
int eh_frame_cursor_uleb128(byte_cursor_t *cursor, uint64_t *value);
int eh_frame_cursor_sleb128(byte_cursor_t *cursor, int64_t *value);

/*
 * decode an absolute, pc-relative or data-relative address. indirection is
 * allowed only when `dereference` is nonzero. failure may consume a scalar.
 */
int eh_frame_cursor_encoded_address(
    const unwind_image_cache_t *cache, byte_cursor_t *cursor,
    uint8_t encoding, uintptr_t data_base, int dereference,
    uintptr_t *value);

/* decode a size_t count; application and indirect bits are invalid. */
int eh_frame_cursor_encoded_count(byte_cursor_t *cursor,
                                  uint8_t encoding, size_t *value);

/*
 * skip an uninterpreted personality value. omit and aligned encodings are
 * rejected; other application and indirection bits are ignored.
 */
int eh_frame_cursor_skip_encoded(byte_cursor_t *cursor,
                                 uint8_t encoding);

/* decode a positive fde range using only the encoding's format bits. */
int eh_frame_cursor_encoded_range(byte_cursor_t *cursor,
                                  uint8_t encoding, uintptr_t *range);

/*
 * parse a freshly cached image. unsupported cies, fdes and cfi programs are
 * skipped; malformed record envelopes and resource failures stop the parse.
 * partial allocations remain owned by `image` for the resolver to release.
 */
eh_frame_parse_result_t eh_frame_parse_image(eh_frame_image_t *image);
