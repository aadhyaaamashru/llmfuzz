/* quirc decoder harness: byte 0 picks the QR version (1..40); the rest is the cell bitmap,
   i.e. exactly what quirc_extract() hands to quirc_decode() for a scanned image. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "quirc.h"
int main(void) {
  static uint8_t buf[1 + QUIRC_MAX_BITMAP];
  size_t n = fread(buf, 1, sizeof(buf), stdin);
  if (n < 2) return 0;
  struct quirc_code *code = calloc(1, sizeof(*code));
  struct quirc_data *data = malloc(sizeof(*data));
  int version = (buf[0] % QUIRC_MAX_VERSION) + 1;
  code->size = version * 4 + 17;
  memcpy(code->cell_bitmap, buf + 1, n - 1);
  quirc_decode_error_t e = quirc_decode(code, data);
  if (e != QUIRC_SUCCESS) { quirc_flip(code); e = quirc_decode(code, data); }
  if (e == QUIRC_SUCCESS && data->payload_len > 0) { volatile uint8_t x = data->payload[data->payload_len - 1]; (void)x; }
  free(data); free(code);
  return 0;
}
