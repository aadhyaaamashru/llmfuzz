/* Minimal QR symbol builder for fuzz harnesses (not part of quirc).
 * Takes version / format-level index / mask / raw DATA codewords, computes Reed-Solomon
 * parity and block interleaving from quirc_version_db, and lays out a full symbol
 * (function patterns from ISO 18004, written independently of quirc's reserved_cell()). */
#ifndef QRENC_H
#define QRENC_H
#include <stdint.h>
#include <string.h>
#include "quirc_internal.h"

#define QE_MAXSZ 177
#define QE_MAXCW 3706
struct qe_sym { int size; uint8_t m[QE_MAXSZ * QE_MAXSZ]; };  /* m[y*size+x] != 0 -> dark */

static uint8_t qe_exp[512], qe_log[256];
static int qe_ready;
static void qe_init(void) {
  int x = 1, i;
  for (i = 0; i < 255; i++) { qe_exp[i] = x; qe_log[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (i = 255; i < 512; i++) qe_exp[i] = qe_exp[i - 255];
  qe_ready = 1;
}
static inline uint8_t qe_mul(uint8_t a, uint8_t b) { return (a && b) ? qe_exp[qe_log[a] + qe_log[b]] : 0; }
static void qe_rs(const uint8_t *d, int nd, int nec, uint8_t *rem) {
  uint8_t gen[80]; int i, j;
  memset(gen, 0, sizeof gen); gen[0] = 1;
  for (i = 0; i < nec; i++)
    for (j = i + 1; j > 0; j--) gen[j] ^= qe_mul(gen[j - 1], qe_exp[i]);
  memset(rem, 0, nec);
  for (i = 0; i < nd; i++) {
    uint8_t f = d[i] ^ rem[0];
    memmove(rem, rem + 1, nec - 1); rem[nec - 1] = 0;
    for (j = 0; j < nec; j++) rem[j] ^= qe_mul(gen[j + 1], f);
  }
}

struct qe_layout { int total, ns, nl, bc, dw, nec, data; };
static void qe_get_layout(int ver, int lvl, struct qe_layout *L) {
  const struct quirc_version_info *v = &quirc_version_db[ver];
  const struct quirc_rs_params *sb = &v->ecc[lvl];
  L->total = v->data_bytes; L->ns = sb->ns; L->dw = sb->dw; L->nec = sb->bs - sb->dw;
  L->nl = (v->data_bytes - sb->bs * sb->ns) / (sb->bs + 1);
  L->bc = L->ns + L->nl;
  L->data = L->dw * L->ns + (L->dw + 1) * L->nl;
}

/* blocks[b] = data+ecc codewords of block b (max 256 bytes each); returns block lengths via blen */
static void qe_make_blocks(const struct qe_layout *L, const uint8_t *data, uint8_t (*blk)[256], int *dlen) {
  int b, off = 0;
  if (!qe_ready) qe_init();
  for (b = 0; b < L->bc; b++) {
    int nd = L->dw + (b >= L->ns);
    memcpy(blk[b], data + off, nd); off += nd;
    qe_rs(blk[b], nd, L->nec, blk[b] + nd);
    dlen[b] = nd;
  }
}
/* ISO interleave: data column by column (short blocks have no last column), then ecc */
static int qe_interleave(const struct qe_layout *L, uint8_t (*blk)[256], const int *dlen, uint8_t *out) {
  int i, b, n = 0;
  for (i = 0; i < L->dw + 1; i++)
    for (b = 0; b < L->bc; b++) if (i < dlen[b]) out[n++] = blk[b][i];
  for (i = 0; i < L->nec; i++)
    for (b = 0; b < L->bc; b++) out[n++] = blk[b][dlen[b] + i];
  return n;
}

/* function-module map, built by marking rectangles (ISO 18004 layout) */
static void qe_mark(uint8_t *f, int size, int y0, int x0, int h, int w) {
  int y;
  for (y = y0; y < y0 + h; y++) memset(f + y * size + x0, 1, (size_t)w);
}
static void qe_function_map(int ver, uint8_t *f) {
  int size = ver * 4 + 17, n = 0, i, j;
  const int *ap = quirc_version_db[ver].apat;
  memset(f, 0, (size_t)size * size);
  qe_mark(f, size, 0, 0, 9, 9);                 /* finder TL + separator + format */
  qe_mark(f, size, 0, size - 8, 9, 8);          /* finder TR */
  qe_mark(f, size, size - 8, 0, 8, 9);          /* finder BL (+ dark module) */
  qe_mark(f, size, 6, 0, 1, size);              /* timing */
  qe_mark(f, size, 0, 6, size, 1);
  if (ver >= 7) {
    qe_mark(f, size, 0, size - 11, 6, 3);       /* version info TR */
    qe_mark(f, size, size - 11, 0, 3, 6);       /* version info BL */
  }
  while (n < QUIRC_MAX_ALIGNMENT && ap[n]) n++;
  for (i = 0; i < n; i++)
    for (j = 0; j < n; j++) {
      if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)) continue;
      qe_mark(f, size, ap[i] - 2, ap[j] - 2, 5, 5);
    }
}
static int qe_mask(int mask, int i, int j) {
  switch (mask) {
  case 0: return (i + j) % 2 == 0;
  case 1: return i % 2 == 0;
  case 2: return j % 3 == 0;
  case 3: return (i + j) % 3 == 0;
  case 4: return (i / 2 + j / 3) % 2 == 0;
  case 5: return (i * j) % 2 + (i * j) % 3 == 0;
  case 6: return ((i * j) % 2 + (i * j) % 3) % 2 == 0;
  default: return ((i * j) % 3 + (i + j) % 2) % 2 == 0;
  }
}
static void qe_finder(struct qe_sym *s, int oy, int ox) {
  int y, x;
  for (y = 0; y < 7; y++) for (x = 0; x < 7; x++) {
    int ring = (y == 0 || y == 6 || x == 0 || x == 6), core = (y >= 2 && y <= 4 && x >= 2 && x <= 4);
    s->m[(oy + y) * s->size + ox + x] = ring || core;
  }
}
static uint16_t qe_format_bits(int lvl, int mask) {
  int d = ((lvl & 3) << 3) | (mask & 7), r = d << 10, i;
  for (i = 14; i >= 10; i--) if (r & (1 << i)) r ^= 0x537 << (i - 10);
  return (uint16_t)(((d << 10) | r) ^ 0x5412);
}
/* cw: interleaved codewords (n of them). fx0/fx1: xor masks applied to the two format copies. */
static void qe_build(struct qe_sym *s, int ver, int lvl, int mask, const uint8_t *cw, int n,
                     uint16_t fx0, uint16_t fx1) {
  int size = ver * 4 + 17, x, y, i, j, k, na = 0, dir = -1;
  long bit = 0, nbits = (long)n * 8;
  static uint8_t fmap[QE_MAXSZ * QE_MAXSZ];
  const int *ap = quirc_version_db[ver].apat;
  uint16_t f;
  s->size = size; memset(s->m, 0, (size_t)size * size);
  qe_function_map(ver, fmap);
  qe_finder(s, 0, 0); qe_finder(s, 0, size - 7); qe_finder(s, size - 7, 0);
  for (i = 8; i < size - 8; i++) { s->m[6 * size + i] = !(i & 1); s->m[i * size + 6] = !(i & 1); }
  while (na < QUIRC_MAX_ALIGNMENT && ap[na]) na++;
  for (i = 0; i < na; i++) for (j = 0; j < na; j++) {
    if ((i == 0 && j == 0) || (i == 0 && j == na - 1) || (i == na - 1 && j == 0)) continue;
    for (y = -2; y <= 2; y++) for (x = -2; x <= 2; x++)
      s->m[(ap[i] + y) * size + ap[j] + x] = (abs(y) == 2 || abs(x) == 2 || (!x && !y));
  }
  s->m[(size - 8) * size + 8] = 1;              /* dark module */
  if (ver >= 7) {
    int v = ver << 12;
    for (i = 17; i >= 12; i--) if (v & (1 << i)) v ^= 0x1f25 << (i - 12);
    v |= ver << 12;
    for (i = 0; i < 18; i++) {
      int b = (v >> i) & 1;
      s->m[(i / 3) * size + size - 11 + i % 3] = b;
      s->m[(size - 11 + i % 3) * size + i / 3] = b;
    }
  }
  /* format info, both copies (ISO 18004 fig. 25) */
  f = qe_format_bits(lvl, mask) ^ fx0;
  { static const int xs[15] = {8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0};
    static const int ys[15] = {0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8};
    for (i = 0; i < 15; i++) s->m[ys[i] * size + xs[i]] = (f >> i) & 1; }
  f = qe_format_bits(lvl, mask) ^ fx1;
  for (i = 0; i < 7; i++) s->m[(size - 1 - i) * size + 8] = (f >> (14 - i)) & 1;
  for (i = 0; i < 8; i++) s->m[8 * size + size - 8 + i] = (f >> (7 - i)) & 1;
  /* data, zigzag from bottom right */
  y = size - 1;
  for (x = size - 1; x > 0; x -= 2) {
    if (x == 6) x--;
    for (;;) {
      for (k = 0; k < 2; k++) {
        int xx = x - k, v = 0;
        if (fmap[y * size + xx]) continue;
        if (bit < nbits) v = (cw[bit >> 3] >> (7 - (bit & 7))) & 1;
        bit++;
        s->m[y * size + xx] = v ^ qe_mask(mask, y, xx);
      }
      y += dir;
      if (y < 0 || y >= size) { y -= dir; dir = -dir; break; }
    }
  }
}
static void qe_to_code(const struct qe_sym *s, struct quirc_code *code, int transpose) {
  int x, y, size = s->size;
  memset(code, 0, sizeof *code); code->size = size;
  for (y = 0; y < size; y++) for (x = 0; x < size; x++)
    if (transpose ? s->m[x * size + y] : s->m[y * size + x]) {
      int p = y * size + x; code->cell_bitmap[p >> 3] |= 1 << (p & 7);
    }
}
#endif
