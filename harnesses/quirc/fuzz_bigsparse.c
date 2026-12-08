/* quirc identify/extract/decode on large sparse images.
 * Input: u16le w, u16le h (each 1..4096; height reduced so that w*h <= 2^20), background byte,
 * then a drawing program (h/draw.h).  One frame, README usage pattern.
 * A 400 ms alarm exits cleanly so that the already-known quirc slow paths (upstream #162)
 * do not eat the fuzzing budget; set QNOALARM=1 to disable when replaying. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/time.h>
#include "quirc.h"
#include "draw.h"
#include "scan.h"
static void on_alarm(int s) { (void)s; _exit(0); }
int main(void) {
  static uint8_t in[1 << 16];
  size_t n = fread(in, 1, sizeof in, stdin);
  if (n < 5) return 0;
  struct rd r = { in + 5, n - 5 };
  long maxpix = getenv("QMAXPIX") ? atol(getenv("QMAXPIX")) : (1L << 20);
  int lim = getenv("QMAXDIM") ? atoi(getenv("QMAXDIM")) : 4096;
  int w = 1 + (in[0] | in[1] << 8) % lim, h = 1 + (in[2] | in[3] << 8) % lim;
  if ((long)w * h > maxpix) h = (int)(maxpix / w);
  if (h < 1) h = 1;
  scan_verbose = getenv("QVERBOSE") != NULL;
  if (!getenv("QNOALARM")) { struct itimerval it = {{0, 0}, {0, 400000}}; signal(SIGALRM, on_alarm); setitimer(ITIMER_REAL, &it, NULL); }
  struct quirc *q = quirc_new();
  if (!q) return 0;
  if (quirc_resize(q, w, h) < 0) { quirc_destroy(q); return 0; }
  int iw, ih;
  uint8_t *img = quirc_begin(q, &iw, &ih);
  memset(img, in[4], (size_t)iw * ih);
  struct canvas c = { img, iw, ih, 3L * iw * ih + 4096 };
  cv_program(&c, &r, 40);
  if (scan_verbose) fprintf(stderr, "image %dx%d\n", iw, ih);
  if (getenv("QDUMP")) { FILE *f = fopen(getenv("QDUMP"), "wb"); fprintf(f, "P5\n%d %d\n255\n", iw, ih); fwrite(img, 1, (size_t)iw * ih, f); fclose(f); }
  quirc_end(q);
  struct quirc_code *code = malloc(sizeof *code);
  struct quirc_data *data = malloc(sizeof *data);
  scan_results(q, code, data);
  free(code); free(data);
  quirc_destroy(q);
  return 0;
}
