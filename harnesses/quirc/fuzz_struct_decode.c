/* Structure-aware quirc_decode harness.
 * Input: 8 header bytes, optional explicit codeword-error entries, then raw DATA codewords.
 *   b0  version = b0 % 40 + 1
 *   b1  bits0-1 format level index (quirc ecc_level), bits2-4 mask, bit5 transpose (mirrored symbol),
 *       bit6 pad short data cyclically instead of with zeros, bit7 enable format-info corruption
 *   b2  if (b2 & 0xc0) == 0xc0: (b2 & 0x1f) + 1 explicit error entries follow the header
 *       (3 bytes each: u16le position in the interleaved codeword stream, xor value)
 *   b3  bulk errors: top 2 bits 2 = one block, 3 = every block; (b3 & 0x3f) % (t + 2) errors per block
 *   b4,b5  xor mask for format copy 0 (15 bits)   b6,b7  xor mask for format copy 1
 * The harness computes correct Reed-Solomon parity + interleaving, builds the cell bitmap and
 * then follows the README decode pattern (flip + retry only after QUIRC_ERROR_DATA_ECC).
 * If env QSTAT names a file, one result byte per execution is appended (first | final << 4). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include "quirc.h"
#include "qrenc.h"

static uint32_t rng;
static uint32_t rnd(void) { rng = rng * 1664525u + 1013904223u; return rng >> 8; }

int main(void) {
  static uint8_t in[8 + 96 + QE_MAXCW], data[QE_MAXCW], cw[QE_MAXCW], blk[81][256];
  static struct qe_sym sym;
  int dlen[81];
  size_t n = fread(in, 1, sizeof in, stdin);
  if (n < 8) return 0;
  int ver = in[0] % 40 + 1, lvl = in[1] & 3, mask = (in[1] >> 2) & 7;
  int transpose = (in[1] >> 5) & 1, cyc = (in[1] >> 6) & 1, fgate = in[1] >> 7;
  int ne = ((in[2] & 0xc0) == 0xc0) ? (in[2] & 0x1f) + 1 : 0;
  const uint8_t *p = in + 8; size_t left = n - 8;
  const uint8_t *errs = p;
  if ((size_t)ne * 3 > left) ne = (int)(left / 3);
  p += ne * 3; left -= (size_t)ne * 3;

  struct qe_layout L; qe_get_layout(ver, lvl, &L);
  for (int i = 0; i < L.data; i++)
    data[i] = ((size_t)i < left) ? p[i] : (cyc && left ? p[i % left] : 0);
  qe_make_blocks(&L, data, blk, dlen);

  /* bulk per-block errors: distinct positions, non-zero magnitudes */
  int bmode = in[3] >> 6, t = L.nec / 2, cnt = (in[3] & 0x3f) % (t + 2);
  rng = in[2] * 65537u + in[3] * 257u + in[0];
  if (bmode >= 2 && cnt) {
    int only = (int)(rnd() % L.bc);
    for (int b = 0; b < L.bc; b++) {
      uint8_t idx[256]; int bl = dlen[b] + L.nec;
      if (bmode == 2 && b != only) continue;
      for (int i = 0; i < bl; i++) idx[i] = i;
      for (int e = 0; e < cnt && e < bl; e++) {
        int j = e + (int)(rnd() % (bl - e)); uint8_t tmp = idx[e]; idx[e] = idx[j]; idx[j] = tmp;
        blk[b][idx[e]] ^= (uint8_t)(rnd() % 255 + 1);
      }
    }
  }
  int ncw = qe_interleave(&L, blk, dlen, cw);
  for (int e = 0; e < ne; e++) {
    unsigned pos = (errs[e * 3] | errs[e * 3 + 1] << 8) % (unsigned)ncw;
    cw[pos] ^= errs[e * 3 + 2];
  }
  uint16_t fx0 = fgate ? ((in[4] | in[5] << 8) & 0x7fff) : 0;
  uint16_t fx1 = fgate ? ((in[6] | in[7] << 8) & 0x7fff) : 0;
  qe_build(&sym, ver, lvl, mask, cw, ncw, fx0, fx1);

  struct quirc_code *code = malloc(sizeof *code);
  struct quirc_data *out = malloc(sizeof *out);
  qe_to_code(&sym, code, transpose);

  quirc_decode_error_t first = quirc_decode(code, out), e = first;
  if (e == QUIRC_ERROR_DATA_ECC) { quirc_flip(code); e = quirc_decode(code, out); }
  if (e == QUIRC_SUCCESS) {
    volatile unsigned sum = 0;
    if (out->payload_len < 0 || out->payload_len >= QUIRC_MAX_PAYLOAD) abort();
    if (out->payload[out->payload_len] != 0) abort();
    for (int i = 0; i < out->payload_len; i++) sum += out->payload[i];
    if (out->version != ver) abort();
  }
  const char *st = getenv("QSTAT");
  if (st) {
    int fd = open(st, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd >= 0) { uint8_t r = (uint8_t)(first | (e << 4)); if (write(fd, &r, 1) != 1) {} close(fd); }
  }
  if (getenv("QVERBOSE"))
    fprintf(stderr, "v%d lvl=%d mask=%d T=%d ne=%d bulk=%d/%d fmtx=%04x/%04x first=%s final=%s len=%d type=%d eci=%u\n",
            ver, lvl, mask, transpose, ne, bmode, cnt, fx0, fx1, quirc_strerror(first), quirc_strerror(e),
            e == QUIRC_SUCCESS ? out->payload_len : -1, out->data_type, out->eci);
  free(out); free(code);
  return 0;
}
