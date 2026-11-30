/* tinycbor external-reader harness: same input format as fuzz_cbor.c (4 flag bytes + CBOR),
   but fed through the public cbor_parser_init_reader() API. The callbacks are a C port of
   upstream's own reference reader (tests/parser/tst_parser.cpp, byteArrayOps): one shared
   stream cursor, read_bytes() unchecked because the library must call can_read_bytes() first.
   Each operation runs on a freshly initialised parser. */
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
int main(void) {
  static uint8_t buf[1 << 16];
  size_t n = fread(buf, 1, sizeof(buf), stdin);
  if (n < 5) return 0;
  uint32_t flags; memcpy(&flags, buf, 4);
  size_t len = n - 4;
  uint8_t *heap = malloc(len); memcpy(heap, buf + 4, len);      /* exact-size block: ASan sees any over-read */
  FILE *sink = fopen("/dev/null", "w");
  for (int op = 0; op < 3; op++) {
    struct Input in = { heap, len, 0 }; CborParser p; CborValue it;
    if (cbor_parser_init_reader(&ops, &p, &it, &in) != CborNoError) break;
    if (op == 0) cbor_value_validate(&it, flags);
    else if (op == 1) cbor_value_to_json_advance(sink, &it, (int)((flags >> 8) & 0x1f));
    else cbor_value_to_pretty_advance_flags(sink, &it, (int)(flags & 0x107));
  }
  fclose(sink); free(heap);
  return 0;
}
