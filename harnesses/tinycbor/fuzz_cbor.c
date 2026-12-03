/* tinycbor fuzz harness: 4 flag bytes, then a CBOR stream.
   validate -> pretty-print -> to-JSON -> manual walk with string dup. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cbor.h"
#include "cborjson.h"
static void walk(CborValue *it, int depth) {
  while (!cbor_value_at_end(it)) {
    CborType ty = cbor_value_get_type(it);
    if (ty == CborInvalidType) return;
    if (cbor_value_is_container(it)) {
      if (depth > 64) return;
      CborValue in; if (cbor_value_enter_container(it, &in) != CborNoError) return;
      walk(&in, depth + 1);
      if (!cbor_value_at_end(&in)) return;   /* leave_container requires the inner iterator at end */
      if (cbor_value_leave_container(it, &in) != CborNoError) return;
      continue;
    }
    if (ty == CborTextStringType || ty == CborByteStringType) {
      size_t len = 0; char small[16]; size_t sl = sizeof(small);
      cbor_value_calculate_string_length(it, &len);
      if (ty == CborTextStringType) { cbor_value_copy_text_string(it, small, &sl, NULL);
        char *d = NULL; size_t dl = 0; if (cbor_value_dup_text_string(it, &d, &dl, NULL) == CborNoError) free(d); }
      else { cbor_value_copy_byte_string(it, (uint8_t *)small, &sl, NULL);
        uint8_t *d = NULL; size_t dl = 0; if (cbor_value_dup_byte_string(it, &d, &dl, NULL) == CborNoError) free(d); }
    } else if (ty == CborIntegerType) { int64_t v; cbor_value_get_int64_checked(it, &v); int iv; cbor_value_get_int_checked(it, &iv);
    } else if (ty == CborTagType) { CborTag t; cbor_value_get_tag(it, &t);
    } else if (ty == CborDoubleType) { double d; cbor_value_get_double(it, &d);
    } else if (ty == CborFloatType) { float f; cbor_value_get_float(it, &f);
    } else if (ty == CborHalfFloatType) { uint16_t h; cbor_value_get_half_float(it, &h);
    } else if (ty == CborSimpleType) { uint8_t s; cbor_value_get_simple_type(it, &s);
    } else if (ty == CborBooleanType) { bool b; cbor_value_get_boolean(it, &b); }
    if (cbor_value_advance(it) != CborNoError) return;
  }
}
int main(void) {
  static uint8_t buf[1 << 16];
  size_t n = fread(buf, 1, sizeof(buf), stdin);
  if (n < 5) return 0;
  uint32_t flags; memcpy(&flags, buf, 4);
  const uint8_t *data = buf + 4; size_t len = n - 4;
  uint8_t *heap = malloc(len); memcpy(heap, data, len);          /* exact-size heap copy: ASan sees any over-read */
  CborParser p; CborValue it;
  FILE *sink = fopen("/dev/null", "w");
  if (cbor_parser_init(heap, len, 0, &p, &it) == CborNoError) {
    CborValue v = it; cbor_value_validate(&v, flags);
    v = it; cbor_value_to_pretty_advance_flags(sink, &v, (int)(flags & 0x107));
    v = it; cbor_value_to_json_advance(sink, &v, (int)((flags >> 8) & 0x1f));
    v = it; walk(&v, 0);
  }
  fclose(sink); free(heap);
  return 0;
}
