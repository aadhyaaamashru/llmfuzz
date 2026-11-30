/* quirc full-pipeline harness: 2 header bytes give width/height (16..255 each), the rest is
   an 8-bit grayscale image. identify -> extract -> decode. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "quirc.h"
int main(void) {
  static uint8_t buf[2 + 255 * 255];
  size_t n = fread(buf, 1, sizeof(buf), stdin);
  if (n < 3) return 0;
  int w = 16 + buf[0] % 240, h = 16 + buf[1] % 240;
  struct quirc *q = quirc_new(); if (!q) return 0;
  if (quirc_resize(q, w, h) < 0) { quirc_destroy(q); return 0; }
  uint8_t *img = quirc_begin(q, NULL, NULL);
  size_t need = (size_t)w * h, have = n - 2;
  memset(img, 255, need); memcpy(img, buf + 2, have < need ? have : need);
  quirc_end(q);
  int c = quirc_count(q);
  struct quirc_code *code = malloc(sizeof(*code)); struct quirc_data *data = malloc(sizeof(*data));
  for (int i = 0; i < c; i++) { quirc_extract(q, i, code);
    if (quirc_decode(code, data) != QUIRC_SUCCESS) { quirc_flip(code); quirc_decode(code, data); } }
  free(code); free(data); quirc_destroy(q);
  return 0;
}
