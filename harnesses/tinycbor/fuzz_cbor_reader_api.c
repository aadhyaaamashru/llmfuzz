/* tinycbor external-reader API-breadth harness.
 *
 * Input:  byte 0 = operation selector (mod NOPS), bytes 1..3 = flags, rest = CBOR stream.
 * Every operation runs on a freshly initialised parser created with the public
 * cbor_parser_init_reader() API.  Only public headers are used.  Every CborError returned
 * by the library is checked before the iterator is used again, and every documented
 * precondition (type checks before typed getters, is_valid before advance, at_end before
 * leave_container) is honoured.  The call sequences are the ones upstream itself uses:
 *   - walk()/OP_DUP        : port of examples/simplereader.c dumprecursive()
 *   - OP_CHUNK             : same loop as src/cbortojson.c text_string_to_escaped()
 *   - OP_CALC_COPY         : calculate_string_length + copy_*_string, as the API docs advise
 *   - OP_VALIDATE_PARSE    : validate, then iterate ("the application can iterate over the
 *                            items with certainty that no errors will appear", cborvalidation.c)
 *
 * Reader callbacks: C port of upstream's reference reader, tests/parser/tst_parser.cpp:819-841
 * (one shared cursor; read_bytes() unchecked because the library contract is that
 * can_read_bytes() is consulted first).  The input lives in an exact-size heap block.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cbor.h"
#include "cborjson.h"

struct Input { const uint8_t *data; size_t size; size_t consumed; };
static bool rd_can_read(void *t, size_t len) { struct Input *in = t; return in->consumed <= in->size && in->size - in->consumed >= len; }
static void *rd_read(void *t, void *dst, size_t offset, size_t len) { struct Input *in = t; return memcpy(dst, in->data + in->consumed + offset, len); }
static void rd_advance(void *t, size_t len) { struct Input *in = t; in->consumed += len; }
static CborError rd_transfer(void *t, const void **userptr, size_t offset, size_t len) {
  struct Input *in = t;
  if (in->consumed > in->size || in->size - in->consumed < offset || in->size - in->consumed - offset < len) return CborErrorUnexpectedEOF;
  in->consumed += offset; *userptr = in->data + in->consumed; in->consumed += len; return CborNoError;
}
static const struct CborParserOperations ops = { rd_can_read, rd_read, rd_advance, rd_transfer };

enum { OP_VALIDATE, OP_JSON, OP_PRETTY, OP_DUP, OP_CALC_COPY, OP_CHUNK, OP_COPY_NONEXT, OP_MAP_FIND,
       OP_STR_EQUALS, OP_ADVANCE, OP_SKIP_TAG, OP_VALIDATE_PARSE, OP_NEXT_BYTE, NOPS };
#define MAXDEPTH 64
#define MAXSTR   ((size_t)1 << 24)       /* harness sanity cap on caller-side allocations */

static volatile uint64_t sink;
static void touch(const void *p, size_t n) { const volatile uint8_t *b = p; while (n--) sink += *b++; }

/* consume one string item at *it using the selected public API, leaving *it at the next item */
static CborError do_string(CborValue *it, CborType type, int mode)
{
  CborError err; size_t len = 0, n;
  switch (mode) {
  case OP_CALC_COPY: {                    /* length pass + copy pass, next = it */
    err = cbor_value_calculate_string_length(it, &len);
    if (err) return err;
    if (len > MAXSTR) return CborErrorDataTooLarge;
    uint8_t *buf = malloc(len + 1); if (!buf) return CborErrorOutOfMemory;
    n = len + 1;
    err = type == CborTextStringType ? cbor_value_copy_text_string(it, (char *)buf, &n, it)
                                     : cbor_value_copy_byte_string(it, buf, &n, it);
    if (!err) touch(buf, n != len + 1 ? n + 1 : n);   /* docs: NUL present iff *buflen changed */
    free(buf); return err; }
  case OP_COPY_NONEXT: {                  /* get/calculate length, copy with next == NULL, then advance */
    if (cbor_value_is_length_known(it)) err = cbor_value_get_string_length(it, &len);
    else err = cbor_value_calculate_string_length(it, &len);
    if (err) return err;
    if (len > MAXSTR) return CborErrorDataTooLarge;
    uint8_t *buf = malloc(len + 1); if (!buf) return CborErrorOutOfMemory;
    n = len + 1;
    err = type == CborTextStringType ? cbor_value_copy_text_string(it, (char *)buf, &n, NULL)
                                     : cbor_value_copy_byte_string(it, buf, &n, NULL);
    if (!err) touch(buf, n != len + 1 ? n + 1 : n);
    free(buf); if (err) return err;
    return cbor_value_advance(it); }
  case OP_CHUNK: {                        /* explicit chunk iteration (cbortojson.c text_string_to_escaped) */
    err = cbor_value_begin_string_iteration(it);
    while (err == CborNoError) {
      const void *ptr = NULL;
      err = type == CborTextStringType ? cbor_value_get_text_string_chunk(it, (const char **)&ptr, &n, it)
                                       : cbor_value_get_byte_string_chunk(it, (const uint8_t **)&ptr, &n, it);
      if (err == CborNoError) touch(ptr, n);
    }
    if (err != CborErrorNoMoreStringChunks) return err;
    return cbor_value_finish_string_iteration(it); }
  default: {                              /* OP_DUP: examples/simplereader.c */
    if (type == CborTextStringType) {
      char *buf;
      err = cbor_value_dup_text_string(it, &buf, &n, it);
      if (err) return err;
      sink += strlen(buf);                /* simplereader.c: printf("\"%s\"\n", buf) */
      free(buf);
    } else {
      uint8_t *buf;
      err = cbor_value_dup_byte_string(it, &buf, &n, it);
      if (err) return err;
      touch(buf, n);                      /* simplereader.c: dumpbytes(buf, n) */
      free(buf);
    }
    return CborNoError; }
  }
}

/* read the value of a fixed-size item (no advance) */
static void get_scalar(const CborValue *it)
{
  switch (cbor_value_get_type(it)) {
  case CborIntegerType: { int64_t v; cbor_value_get_int64(it, &v); sink += (uint64_t)v; break; }
  case CborTagType: { CborTag t; cbor_value_get_tag(it, &t); sink += t; break; }
  case CborSimpleType: { uint8_t s; cbor_value_get_simple_type(it, &s); sink += s; break; }
  case CborBooleanType: { bool b; cbor_value_get_boolean(it, &b); sink += b; break; }
  case CborHalfFloatType: { uint16_t h; cbor_value_get_half_float(it, &h); sink += h; break; }
  case CborFloatType: { float f; cbor_value_get_float(it, &f); sink += (f == 0.0f); break; }
  case CborDoubleType: { double d; cbor_value_get_double(it, &d); sink += (d == 0.0); break; }
  default: break;
  }
}

/* port of examples/simplereader.c dumprecursive(); 'mode' selects the string API */
static CborError walk(CborValue *it, int depth, int mode)
{
  while (!cbor_value_at_end(it)) {
    CborError err; CborType type = cbor_value_get_type(it);
    switch (type) {
    case CborArrayType: case CborMapType: {
      CborValue rec;
      if (depth >= MAXDEPTH) return CborErrorNestingTooDeep;
      err = cbor_value_enter_container(it, &rec); if (err) return err;
      err = walk(&rec, depth + 1, mode); if (err) return err;
      err = cbor_value_leave_container(it, &rec); if (err) return err;
      continue; }
    case CborByteStringType: case CborTextStringType:
      err = do_string(it, type, mode); if (err) return err;
      continue;
    case CborInvalidType: return CborErrorUnknownType;
    default: get_scalar(it); break;
    }
    err = cbor_value_advance_fixed(it); if (err) return err;
  }
  return CborNoError;
}

/* consume a single item the caller just located (map_find_value / skip_tag result) */
static CborError consume_one(CborValue *v)
{
  CborType type = cbor_value_get_type(v);
  if (type == CborTextStringType || type == CborByteStringType) return do_string(v, type, OP_DUP);
  if (type == CborArrayType || type == CborMapType) {
    CborValue rec; CborError err = cbor_value_enter_container(v, &rec);
    if (err) return err;
    err = walk(&rec, 1, OP_DUP); if (err) return err;
    return cbor_value_leave_container(v, &rec);
  }
  if (type == CborInvalidType) return CborErrorUnknownType;
  get_scalar(v);
  return cbor_value_advance_fixed(v);
}

int main(void)
{
  static uint8_t buf[1 << 16];
  size_t n = fread(buf, 1, sizeof(buf), stdin);
  if (n < 5) return 0;
  unsigned op = buf[0] % NOPS;
  uint32_t fl = buf[1] | (uint32_t)buf[2] << 8 | (uint32_t)buf[3] << 16 | (uint32_t)buf[1] << 24;
  size_t len = n - 4;
  uint8_t *heap = malloc(len); memcpy(heap, buf + 4, len);      /* exact-size block: ASan sees any over-read */
  FILE *out = fopen("/dev/null", "w");
  struct Input in = { heap, len, 0 }; CborParser p; CborValue it; CborError err;

  if (cbor_parser_init_reader(&ops, &p, &it, &in) != CborNoError) goto done;
  switch (op) {
  case OP_VALIDATE: cbor_value_validate(&it, fl); break;
  case OP_JSON:     cbor_value_to_json_advance(out, &it, (int)(fl & 0x1f)); break;
  case OP_PRETTY:   cbor_value_to_pretty_advance_flags(out, &it, (int)(fl & 0x107)); break;
  case OP_DUP: case OP_CALC_COPY: case OP_CHUNK: case OP_COPY_NONEXT:
    walk(&it, 0, (int)op); break;
  case OP_MAP_FIND:
    if (cbor_value_is_map(&it)) {
      static const char *const keys[] = { "a", "b", "key", "" };
      for (unsigned k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        CborValue el;
        err = cbor_value_map_find_value(&it, keys[k], &el);
        if (err) break;
        if (cbor_value_is_valid(&el) && consume_one(&el) != CborNoError) break;
      }
    }
    break;
  case OP_STR_EQUALS:
    if (cbor_value_is_container(&it)) {
      CborValue el; bool eq;
      if (cbor_value_enter_container(&it, &el) != CborNoError) break;
      while (!cbor_value_at_end(&el) && cbor_value_is_valid(&el)) {
        if (cbor_value_text_string_equals(&el, "abc", &eq) != CborNoError) break;
        sink += eq;
        if (cbor_value_advance(&el) != CborNoError) break;
      }
    }
    break;
  case OP_ADVANCE:
    if (fl & 1) { cbor_value_advance(&it); break; }
    if (cbor_value_is_container(&it)) {
      CborValue el;
      if (cbor_value_enter_container(&it, &el) != CborNoError) break;
      err = CborNoError;
      while (!err && !cbor_value_at_end(&el) && cbor_value_is_valid(&el)) err = cbor_value_advance(&el);
      if (!err && cbor_value_at_end(&el)) cbor_value_leave_container(&it, &el);
    }
    break;
  case OP_SKIP_TAG:
    if (cbor_value_is_container(&it)) {
      CborValue el;
      if (cbor_value_enter_container(&it, &el) != CborNoError) break;
      while (!cbor_value_at_end(&el) && cbor_value_is_valid(&el)) {
        if (cbor_value_skip_tag(&el) != CborNoError) break;
        if (cbor_value_at_end(&el) || !cbor_value_is_valid(&el)) break;
        if (consume_one(&el) != CborNoError) break;
      }
    } else if (cbor_value_skip_tag(&it) == CborNoError && cbor_value_is_valid(&it)) {
      consume_one(&it);
    }
    break;
  case OP_VALIDATE_PARSE:
    err = (fl & 1) ? cbor_value_validate_basic(&it) : cbor_value_validate(&it, CborValidateBasic);
    if (err == CborNoError) walk(&it, 0, OP_DUP);
    break;
  case OP_NEXT_BYTE: {
    /* documented as "may return garbage" for external sources: never dereferenced here */
    const uint8_t *nb = cbor_value_get_next_byte(&it);
    sink += (nb >= heap && nb < heap + len);
    if (cbor_value_advance(&it) == CborNoError) { nb = cbor_value_get_next_byte(&it); sink += (nb >= heap && nb < heap + len); }
    break; }
  }
done:
  fclose(out); free(heap);
  return 0;
}
