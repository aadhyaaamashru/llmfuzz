/* Compact drawing program interpreter shared by the image harnesses (not part of quirc).
 * Turns a few fuzz bytes into a grayscale image containing finder patterns, whole QR symbols
 * (via qrenc.h) under an affine map, alignment patterns, serpentine shapes, noise, ... */
#ifndef DRAW_H
#define DRAW_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "qrenc.h"

struct rd { const uint8_t *p; size_t n; };
static int rd8(struct rd *r) { if (!r->n) return 0; r->n--; return *r->p++; }
static int rd16(struct rd *r) { int a = rd8(r); return a | rd8(r) << 8; }
static int rds16(struct rd *r) { return (int16_t)rd16(r); }

struct canvas { uint8_t *px; int w, h; long budget; };

static void cv_rect(struct canvas *c, long x, long y, long w, long h, uint8_t col) {
  long x1 = x + w, y1 = y + h, yy;
  if (x < 0) x = 0;
  if (y < 0) y = 0;
  if (x1 > c->w) x1 = c->w;
  if (y1 > c->h) y1 = c->h;
  if (x >= x1 || y >= y1) return;
  c->budget -= (x1 - x) * (y1 - y);
  if (c->budget < 0) return;
  for (yy = y; yy < y1; yy++) memset(c->px + yy * c->w + x, col, (size_t)(x1 - x));
}
/* square-module pattern drawn from a small matrix, module size mx x my pixels */
static void cv_modules(struct canvas *c, long ox, long oy, int mx, int my, const uint8_t *m, int n, uint8_t fg, uint8_t bg) {
  int x, y;
  for (y = 0; y < n; y++) for (x = 0; x < n; x++)
    cv_rect(c, ox + (long)x * mx, oy + (long)y * my, mx, my, m[y * n + x] ? fg : bg);
}
static void cv_finder(struct canvas *c, long ox, long oy, int mx, int my, uint8_t fg, uint8_t bg) {
  uint8_t m[49]; int x, y;
  for (y = 0; y < 7; y++) for (x = 0; x < 7; x++)
    m[y * 7 + x] = (y == 0 || y == 6 || x == 0 || x == 6) || (y >= 2 && y <= 4 && x >= 2 && x <= 4);
  cv_rect(c, ox - mx, oy - my, 9L * mx, 9L * my, bg);
  cv_modules(c, ox, oy, mx, my, m, 7, fg, bg);
}
static void cv_align(struct canvas *c, long ox, long oy, int mx, int my, uint8_t fg, uint8_t bg) {
  uint8_t m[25]; int x, y;
  for (y = 0; y < 5; y++) for (x = 0; x < 5; x++)
    m[y * 5 + x] = (y == 0 || y == 4 || x == 0 || x == 4 || (x == 2 && y == 2));
  cv_modules(c, ox, oy, mx, my, m, 5, fg, bg);
}
/* symbol under affine map: pixel = O + u*(ax,ay)/16 + v*(bx,by)/16, (u,v) in modules */
static void cv_symbol(struct canvas *c, const struct qe_sym *s, double ox, double oy,
                      double ax, double ay, double bx, double by, int qz, uint8_t fg, uint8_t bg) {
  double det = ax * by - bx * ay, lo = -qz, hi = s->size + qz;
  double cx[4] = {lo, hi, lo, hi}, cy[4] = {lo, lo, hi, hi};
  double minx = 1e18, maxx = -1e18, miny = 1e18, maxy = -1e18;
  long X, Y, x0, x1, y0, y1; int i;
  if (fabs(det) < 1e-9) return;
  for (i = 0; i < 4; i++) {
    double px = ox + cx[i] * ax + cy[i] * bx, py = oy + cx[i] * ay + cy[i] * by;
    if (px < minx) minx = px;
    if (px > maxx) maxx = px;
    if (py < miny) miny = py;
    if (py > maxy) maxy = py;
  }
  x0 = minx < 0 ? 0 : (long)minx; y0 = miny < 0 ? 0 : (long)miny;
  x1 = maxx >= c->w ? c->w - 1 : (long)maxx; y1 = maxy >= c->h ? c->h - 1 : (long)maxy;
  if (x0 > x1 || y0 > y1) return;
  c->budget -= (x1 - x0 + 1) * (y1 - y0 + 1);
  if (c->budget < 0) return;
  for (Y = y0; Y <= y1; Y++) for (X = x0; X <= x1; X++) {
    double dx = X + 0.5 - ox, dy = Y + 0.5 - oy;
    double u = (dx * by - dy * bx) / det, v = (dy * ax - dx * ay) / det;
    if (u < lo || v < lo || u >= hi || v >= hi) continue;
    if (u < 0 || v < 0 || u >= s->size || v >= s->size) { c->px[Y * c->w + X] = bg; continue; }
    c->px[Y * c->w + X] = s->m[(int)v * s->size + (int)u] ? fg : bg;
  }
}
static void cv_program(struct canvas *c, struct rd *r, int maxops) {
  static struct qe_sym sym;
  static uint8_t data[QE_MAXCW], cw[QE_MAXCW], blk[81][256];
  int dlen[81], op;
  for (op = 0; op < maxops && r->n && c->budget > 0; op++) {
    int o = rd8(r), kind = o & 15, inv = (o >> 4) & 1, big = (o >> 5) & 1;
    uint8_t fg = inv ? 255 : 0, bg = inv ? 0 : 255;
    switch (kind) {
    case 0: case 10: {                 /* filled rectangle */
      long x = rd16(r) % (c->w + 1), y = rd16(r) % (c->h + 1);
      long w = big ? rd16(r) : rd8(r), h = big ? rd16(r) : rd8(r);
      cv_rect(c, x, y, w, h, (uint8_t)rd8(r));
      break; }
    case 1: case 11: {                 /* finder pattern */
      long x = rd16(r) % (c->w + 16) - 8, y = rd16(r) % (c->h + 16) - 8;
      int m = rd8(r), mx = 1 + (big ? m : m % 12), my = (o & 0x40) ? 1 + rd8(r) % (big ? 256 : 12) : mx;
      cv_finder(c, x, y, mx, my, fg, bg);
      break; }
    case 2: case 12: case 13: {        /* whole QR symbol */
      int ver = rd8(r) % 40 + 1, f = rd8(r), lvl = f & 3, mask = (f >> 2) & 7, qz = (f & 0x20) ? 0 : 3, n, i, dl;
      double ox = rd16(r) % (c->w + 64) - 32, oy = rd16(r) % (c->h + 64) - 32, ax, ay, bx, by;
      struct qe_layout L;
      if (big) { ax = rds16(r) / 16.0; ay = rds16(r) / 16.0; bx = rds16(r) / 16.0; by = rds16(r) / 16.0; }
      else { int m = 1 + rd8(r) % 10, rot = (f >> 6) & 3;
        static const int ca[4] = {1, 0, -1, 0}, sa[4] = {0, 1, 0, -1};
        ax = m * ca[rot]; ay = m * sa[rot]; bx = -m * sa[rot]; by = m * ca[rot];
        if (o & 0x40) { double t = bx; bx = ax; ax = t; t = by; by = ay; ay = t; }   /* mirrored */
        if (rot == 1) ox += m * (ver * 4 + 17);
        if (rot == 2) { ox += m * (ver * 4 + 17); oy += m * (ver * 4 + 17); }
        if (rot == 3) oy += m * (ver * 4 + 17);
      }
      qe_get_layout(ver, lvl, &L);
      dl = rd8(r);
      for (i = 0; i < L.data; i++) data[i] = (dl && r->n) ? r->p[i % ((size_t)dl < r->n ? (size_t)dl : r->n)] : 0;
      r->p += ((size_t)dl < r->n ? (size_t)dl : r->n); r->n -= ((size_t)dl < r->n ? (size_t)dl : r->n);
      qe_make_blocks(&L, data, blk, dlen);
      n = qe_interleave(&L, blk, dlen, cw);
      qe_build(&sym, ver, lvl, mask, cw, n, 0, 0);
      cv_symbol(c, &sym, ox, oy, ax, ay, bx, by, qz, fg, bg);
      break; }
    case 3: {                          /* three finders + timing + alignment for an N-module grid */
      long x = rd16(r) % (c->w + 1), y = rd16(r) % (c->h + 1);
      int mx = 1 + rd8(r) % (big ? 32 : 6), my = (o & 0x40) ? 1 + rd8(r) % 6 : mx, N = 14 + rd8(r) % 200, i;
      cv_rect(c, x - mx, y - my, (long)(N + 2) * mx, (long)(N + 2) * my, bg);
      cv_finder(c, x, y, mx, my, fg, bg);
      cv_finder(c, x + (long)(N - 7) * mx, y, mx, my, fg, bg);
      cv_finder(c, x, y + (long)(N - 7) * my, mx, my, fg, bg);
      for (i = 8; i < N - 8; i += 2) { cv_rect(c, x + (long)i * mx, y + 6L * my, mx, my, fg); cv_rect(c, x + 6L * mx, y + (long)i * my, mx, my, fg); }
      if (N > 21) cv_align(c, x + (long)(N - 9) * mx, y + (long)(N - 9) * my, mx, my, fg, bg);
      break; }
    case 4: {                          /* alignment pattern */
      long x = rd16(r) % (c->w + 1), y = rd16(r) % (c->h + 1); int m = 1 + rd8(r) % (big ? 64 : 8);
      cv_align(c, x, y, m, m, fg, bg);
      break; }
    case 5: {                          /* noise */
      long x = rd16(r) % (c->w + 1), y = rd16(r) % (c->h + 1), w = big ? rd16(r) : rd8(r), h = big ? rd16(r) : rd8(r), xx, yy;
      uint32_t s = (uint32_t)rd8(r) * 2654435761u + 1; int dens = rd8(r);
      if (x + w > c->w) w = c->w - x;
      if (y + h > c->h) h = c->h - y;
      if (w <= 0 || h <= 0) break;
      c->budget -= w * h; if (c->budget < 0) break;
      for (yy = y; yy < y + h; yy++) for (xx = x; xx < x + w; xx++) {
        s = s * 1664525u + 1013904223u;
        if ((int)(s >> 24) < dens) c->px[yy * c->w + xx] = (uint8_t)(s >> 16);
      }
      break; }
    case 6: {                          /* serpentine: deep flood-fill shapes */
      long x = rd16(r) % (c->w + 1), y = rd16(r) % (c->h + 1), w = big ? rd16(r) : rd8(r), h = big ? rd16(r) : rd8(r), i;
      int p = 2 + rd8(r) % 6, vert = (o >> 6) & 1;
      cv_rect(c, x, y, w, h, bg);
      if (vert) { for (i = 0; i * p < w; i++) { cv_rect(c, x + i * p, y, 1, h, fg); cv_rect(c, x + i * p, (i & 1) ? y : y + h - 1, p + 1, 1, fg); } }
      else { for (i = 0; i * p < h; i++) { cv_rect(c, x, y + i * p, w, 1, fg); cv_rect(c, (i & 1) ? x : x + w - 1, y + i * p, 1, p + 1, fg); } }
      break; }
    case 7: {                          /* nested square rings */
      long x = rd16(r) % (c->w + 1), y = rd16(r) % (c->h + 1); int t = 1 + rd8(r) % (big ? 64 : 8), k = 1 + rd8(r) % 8, i;
      for (i = k; i > 0; i--) cv_rect(c, x - (long)i * t, y - (long)i * t, 2L * i * t + t, 2L * i * t + t, (i & 1) ? fg : bg);
      cv_rect(c, x, y, t, t, (k & 1) ? bg : fg);
      break; }
    case 8: {                          /* copy rectangle */
      long sx = rd16(r) % (c->w + 1), sy = rd16(r) % (c->h + 1), dx = rd16(r) % (c->w + 1), dy = rd16(r) % (c->h + 1);
      long w = big ? rd16(r) : rd8(r), h = big ? rd16(r) : rd8(r), yy;
      if (sx + w > c->w) w = c->w - sx;
      if (dx + w > c->w) w = c->w - dx;
      if (sy + h > c->h) h = c->h - sy;
      if (dy + h > c->h) h = c->h - dy;
      if (w <= 0 || h <= 0) break;
      c->budget -= w * h; if (c->budget < 0) break;
      if (dy <= sy) for (yy = 0; yy < h; yy++) memmove(c->px + (dy + yy) * c->w + dx, c->px + (sy + yy) * c->w + sx, (size_t)w);
      else for (yy = h - 1; yy >= 0; yy--) memmove(c->px + (dy + yy) * c->w + dx, c->px + (sy + yy) * c->w + sx, (size_t)w);
      break; }
    case 9: {                          /* vertical gradient over the whole image (shifts the Otsu threshold) */
      int base = rd8(r), step = rd8(r); long yy, xx;
      c->budget -= (long)c->w * c->h; if (c->budget < 0) break;
      for (yy = 0; yy < c->h; yy++) for (xx = 0; xx < c->w; xx++) {
        int v = c->px[yy * c->w + xx] + ((base + (int)(yy * step / 16)) & 0x7f) - 64;
        c->px[yy * c->w + xx] = (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v);
      }
      break; }
    default: {                         /* raw pixels: next n bytes copied to an arbitrary offset */
      long off = ((long)rd16(r) | (long)rd8(r) << 16) % ((long)c->w * c->h + 1); size_t n = (size_t)rd8(r) + 1;
      if (n > r->n) n = r->n;
      if ((long)n > (long)c->w * c->h - off) n = (size_t)((long)c->w * c->h - off);
      memcpy(c->px + off, r->p, n); r->p += n; r->n -= n;
      break; }
    }
  }
}
#endif
