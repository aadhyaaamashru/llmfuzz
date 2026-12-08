/* README usage pattern after quirc_end(): count, extract each index, decode, flip only after DATA_ECC */
#ifndef SCAN_H
#define SCAN_H
#include <stdio.h>
#include "quirc.h"
static int scan_verbose;
static void scan_results(struct quirc *q, struct quirc_code *code, struct quirc_data *data) {
  int n = quirc_count(q), i;
  if (scan_verbose) fprintf(stderr, "  count=%d\n", n);
  for (i = 0; i < n; i++) {
    quirc_decode_error_t e;
    quirc_extract(q, i, code);
    e = quirc_decode(code, data);
    if (e == QUIRC_ERROR_DATA_ECC) { quirc_flip(code); e = quirc_decode(code, data); }
    if (e == QUIRC_SUCCESS) {
      volatile unsigned s = 0; int k;
      if (data->payload_len < 0 || data->payload_len >= QUIRC_MAX_PAYLOAD || data->payload[data->payload_len]) abort();
      for (k = 0; k < data->payload_len; k++) s += data->payload[k];
    }
    if (scan_verbose) fprintf(stderr, "  grid %d size=%d: %s len=%d\n", i, code->size, quirc_strerror(e), e ? -1 : data->payload_len);
  }
}
#endif
