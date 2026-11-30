/* quirc object lifecycle: one struct quirc, fuzz-chosen sequence of quirc_resize (grow, shrink,
 * 1xN, Nx1, tiny, wide-but-small, failing sizes) and frames (begin, fill, end, count, extract
 * every index, decode, flip only after DATA_ECC).  Only documented call orders are used:
 * results are extracted only from the most recent quirc_end() and never after a resize.
 * Each image is capped at 2^18 pixels.  Ops (low 3 bits of the opcode byte):
 *   0/1 resize   2/3/4 frame drawn by a program   5 frame from raw bytes (tiled)
 *   6 frame reusing whatever is in the buffer      7 re-extract the last frame's results again */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <signal.h>
#include <unistd.h>
#include <sys/time.h>
#include "quirc.h"
#include "draw.h"
#include "scan.h"
#define MAXPIX (1L << 18)
static void on_alarm(int s) { (void)s; _exit(0); }
int main(void) {
  static uint8_t in[1 << 16];
  size_t n = fread(in, 1, sizeof in, stdin);
  if (n < 2) return 0;
  struct rd r = { in, n };
  scan_verbose = getenv("QVERBOSE") != NULL;
  if (!getenv("QNOALARM")) { struct itimerval it = {{0, 0}, {0, 500000}}; signal(SIGALRM, on_alarm); setitimer(ITIMER_REAL, &it, NULL); }
  struct quirc *q = quirc_new();
  struct quirc_code *code = malloc(sizeof *code);
  struct quirc_data *data = malloc(sizeof *data);
  int sized = 0, fresh = 0, steps;
  long total = 0;
  for (steps = 0; steps < 24 && r.n && total < 6 * MAXPIX; steps++) {
    int o = rd8(&r), kind = o & 7, sub = o >> 3;
    if (kind <= 1) {
      int a = rd16(&r), b = rd16(&r), w, h, rc;
      switch (sub % 8) {
      case 0: w = a % 16; h = b % 16; break;                 /* tiny, including 0 */
      case 1: w = 1; h = 1 + b % 4096; break;
      case 2: w = 1 + a % 4096; h = 1; break;
      case 3: w = 1 + a % 4096; h = 1 + b % 64; break;       /* very wide */
      case 4: w = 1 + a % 64; h = 1 + b % 4096; break;       /* very tall */
      case 5: if (a & 1) { w = -1 - a; h = b; } else { w = INT_MAX - a % 4; h = INT_MAX - b % 4; } break;   /* must fail cleanly */
      default: w = 1 + a % 640; h = 1 + b % 640; break;
      }
      if (sub % 8 != 5 && w > 0 && h > 0 && (long)w * h > MAXPIX) { if (w >= h) w = (int)(MAXPIX / h); else h = (int)(MAXPIX / w); }
      rc = quirc_resize(q, w, h);
      if (scan_verbose) fprintf(stderr, "resize(%d,%d) = %d\n", w, h, rc);
#ifdef ALLOW_STALE   /* NOT documented usage: lets op 7 call quirc_extract() after a resize without a new quirc_end() */
      if (rc == 0) sized = 1;
#else
      if (rc == 0) { sized = 1; fresh = 0; }
#endif
    } else if (kind <= 6) {
      int iw, ih; uint8_t *img;
      if (!sized) continue;
      img = quirc_begin(q, &iw, &ih);
      if (sub & 1) img = quirc_begin(q, &iw, &ih);           /* begin twice is harmless */
      total += (long)iw * ih + 1;
      if (scan_verbose) fprintf(stderr, "frame %dx%d kind %d\n", iw, ih, kind);
      if (kind <= 4) {
        struct canvas c = { img, iw, ih, 3L * iw * ih + 4096 };
        if ((size_t)iw * ih) memset(img, (sub & 2) ? 0 : 255, (size_t)iw * ih);
        cv_program(&c, &r, 1 + (sub >> 2) % 8);
      } else if (kind == 5) {
        size_t len = (size_t)rd16(&r) % 2048 + 1, i, np = (size_t)iw * ih;
        if (len > r.n) len = r.n;
        if (len) for (i = 0; i < np; i++) img[i] = r.p[i % len];
        else if (np) memset(img, 255, np);
        r.p += len; r.n -= len;
      }
      quirc_end(q);
      fresh = 1;
      scan_results(q, code, data);
    } else {
      if (fresh) scan_results(q, code, data);
    }
  }
  free(code); free(data);
  quirc_destroy(q);
  return 0;
}
