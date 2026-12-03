/* Length-aware loaders + encodings + top != NULL + SAX policies + all option callbacks + save paths + locale.
   Input: 4 selector bytes, then the raw document bytes (may contain NULs / UTF-16).
   No application-side stash here: nodes are only reached through the tree the loader returned / the top node. */
#define _GNU_SOURCE
#include "common.h"
#include <locale.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#ifndef LOCDIR
#define LOCDIR "/nonexistent"
#endif
typedef struct { const unsigned char *p; size_t n, off; unsigned mode, calls; } rd_t;
static size_t rd_cb(void *d, void *buf, size_t bytes) {
  rd_t *r = d; size_t avail = r->n - r->off, k = bytes;
  r->calls++;
  if (r->mode == 1 && k > 1) k = 1;                              /* at most one byte per call */
  else if (r->mode == 2 && (r->calls % 5) == 0 && k > 1) k--;    /* occasional short read */
  else if (r->mode == 3 && r->calls > 300) return 0;             /* I/O error mid-stream */
  if (k > avail) k = avail;
  if (k) memcpy(buf, r->p + r->off, k);
  r->off += k;
  return k;
}
typedef struct { unsigned policy, events, limit; } sx_t;
static bool sax(void *d, mxml_node_t *node, mxml_sax_event_t ev) {
  sx_t *s = d; s->events++;
  switch (s->policy) {
    case 0: if (ev != MXML_SAX_EVENT_ELEMENT_CLOSE) mxmlRetain(node); break;          /* doc example 1 */
    case 1:                                                                           /* doc example 2 */
      if (ev == MXML_SAX_EVENT_ELEMENT_OPEN) { const char *e = mxmlGetElement(node); if (e && (e[0] == 'a' || e[0] == 'h' || e[0] == 'b' || e[0] == 't')) mxmlRetain(node); }
      else if (ev == MXML_SAX_EVENT_DECLARATION || ev == MXML_SAX_EVENT_DIRECTIVE) mxmlRetain(node);
      else if (ev == MXML_SAX_EVENT_DATA) { if (mxmlGetRefCount(mxmlGetParent(node)) > 1) mxmlRetain(node); }
      break;
    case 2: break;                                                                    /* retain nothing */
    default: if (ev != MXML_SAX_EVENT_ELEMENT_CLOSE) mxmlRetain(node);                /* stop after N events */
             if (s->events > s->limit) return false; break;
  }
  if (node) g_acc += (unsigned long)mxmlGetType(node);
  return true;
}
static mxml_type_t type_cb(void *d, mxml_node_t *node) {
  const char *t = mxmlElementGetAttr(node, "type"); (void)d;
  if (!t) t = mxmlGetElement(node);
  if (!t) t = "text";
  switch (t[0]) {
    case 'i': return MXML_TYPE_INTEGER;  case 'o': return MXML_TYPE_OPAQUE;
    case 'r': return MXML_TYPE_REAL;     case 'c': return MXML_TYPE_CUSTOM;
    case 'x': return MXML_TYPE_IGNORE;   default:  return MXML_TYPE_TEXT;
  }
}
static void cust_free(void *d, void *p) { (void)d; free(p); }
static bool cust_load(void *d, mxml_node_t *node, const char *data) {
  (void)d;
  if (!node || data[0] == '!') return false;
  return mxmlSetCustom(node, strdup(data), cust_free, NULL);
}
static char *cust_save(void *d, mxml_node_t *node) {
  const char *s = mxmlGetCustom(node); (void)d;
  if (!s || s[0] == '#') return NULL;
  return strdup(s);
}
static int ent_cb(void *d, const char *name) {
  (void)d;
  if (!strcmp(name, "nbsp")) return 160;
  if (!strcmp(name, "big")) return 0x7fffffff;
  if (!strcmp(name, "max")) return 0x10ffff;
  if (!strcmp(name, "neg")) return -2;
  if (!strcmp(name, "nul")) return 0;
  if (!strcmp(name, "ctl")) return 7;
  if (!strcmp(name, "sur")) return 0xd800;
  if (name[0] == 'z') return 0x20000 + (unsigned char)name[1] * 4099;
  return -1;
}
static char g_long[400];
static const char *ws_cb(void *d, mxml_node_t *node, mxml_ws_t w) {
  const char *e = mxmlGetElement(node); (void)d;
  unsigned k = (unsigned)mxmlGetType(node) * 3 + (unsigned)w + (e ? (unsigned)strlen(e) : 0);
  switch (k % 7) {
    case 0: return NULL;   case 1: return "\n";    case 2: return "\t";
    case 3: return "  ";   case 4: return g_long;  case 5: return "\r\n\t\t";
    default: return "";
  }
}
typedef struct { char *buf; size_t cap, len, fail_at; } wr_t;
static size_t wr_cb(void *d, void *buf, size_t bytes) {
  wr_t *w = d;
  if (w->len + bytes > w->fail_at) return 0;
  if (w->len + bytes > w->cap) abort();          /* SaveIO produced more than SaveAllocString did */
  memcpy(w->buf + w->len, buf, bytes); w->len += bytes;
  return bytes;
}
static mxml_node_t *do_load(mxml_node_t *top, mxml_options_t *o, unsigned loader, unsigned rmode, const unsigned char *p, size_t n) {
  mxml_node_t *r = NULL;
  switch (loader) {
    case 0: { rd_t rd = { p, n, 0, rmode, 0 }; r = mxmlLoadIO(top, o, rd_cb, &rd); break; }
    case 1: { if (!n) break; FILE *fp = fmemopen((void *)p, n, "rb"); if (fp) { r = mxmlLoadFile(top, o, fp); fclose(fp); } break; }
    case 2: { int fd = memfd_create("in", 0); if (fd >= 0) { if (write(fd, p, n) == (ssize_t)n) { lseek(fd, 0, SEEK_SET); r = mxmlLoadFd(top, o, fd); } close(fd); } break; }
    default: { char *s = dupz(p, n); r = mxmlLoadString(top, o, s); free(s); break; }
  }
  return r;
}
int main(void) {
  read_input();
  if (g_n < 5) return 0;
  unsigned b0 = g_in[0], b1 = g_in[1], b2 = g_in[2], b3 = g_in[3];
  size_t n = g_n - 4;
  unsigned char *data = malloc(n); memcpy(data, g_in + 4, n);     /* exact-size heap copy of the document */
  memset(g_long, ' ', sizeof(g_long) - 1); g_long[0] = '\n';
  setenv("LOCPATH", LOCDIR, 1);
  static const char * const locs[] = { "C", "de_DE.UTF-8", "ps_AF.UTF-8", "C" };
  setlocale(LC_ALL, locs[b2 & 3]);
  mxml_options_t *o = mxmlOptionsNew();
  mxmlOptionsSetErrorCallback(o, quiet, NULL);
  static const mxml_type_t types[] = { MXML_TYPE_OPAQUE, MXML_TYPE_TEXT, MXML_TYPE_INTEGER, MXML_TYPE_REAL, MXML_TYPE_CUSTOM, MXML_TYPE_IGNORE, MXML_TYPE_TEXT, MXML_TYPE_CUSTOM };
  unsigned tm = b0 & 7;
  mxmlOptionsSetTypeValue(o, types[tm]);
  if (tm == 6) mxmlOptionsSetTypeCallback(o, type_cb, NULL);
  if (tm == 4 || tm == 6) mxmlOptionsSetCustomCallbacks(o, cust_load, cust_save, NULL);
  sx_t sx = { (b0 >> 4) & 3, 0, b2 >> 4 };
  if (b0 & 8) mxmlOptionsSetSAXCallback(o, sax, &sx);
  static const int wraps[] = { 0, 1, 20, 72 };
  mxmlOptionsSetWrapMargin(o, wraps[(b1 >> 4) & 3]);
  if (b1 & 0x40) mxmlOptionsSetWhitespaceCallback(o, ws_cb, NULL);
  if (b1 & 0x80) mxmlOptionsSetEntityCallback(o, ent_cb, NULL);
  mxml_node_t *top = NULL;
  if (b0 & 0x40) {
    if (b0 & 0x80) top = mxmlNewXML("1.0");
    else { top = mxmlNewElement(NULL, "top"); mxmlElementSetAttr(top, "k", "v"); mxmlNewOpaque(top, "pre"); }
  }
  unsigned loader = (b1 >> 2) & 3, rmode = b1 & 3;
  mxml_node_t *r = do_load(top, o, loader, rmode, data, n);
  if (b2 & 4) {                                   /* load a second time (same top, or an independent tree) */
    sx.events = 0;
    mxml_node_t *r2 = do_load(top, o, loader, rmode, data, n);
    if (r2) touch_node(r2);
    if (!top) mxmlDelete(r2);
  }
  mxml_node_t *root = top ? top : r;
  if (r) touch_node(r);
  if (root) {
    walk_tree(root);
    mxml_index_t *ix = mxmlIndexNew(root, "a", NULL);
    if (ix) { mxmlIndexFind(ix, "a", NULL); mxmlIndexReset(ix); while (mxmlIndexEnum(ix)) g_acc++; mxmlIndexDelete(ix); }
    ix = mxmlIndexNew(root, NULL, "id");
    if (ix) { mxmlIndexFind(ix, "a", "1"); mxmlIndexFind(ix, NULL, "1"); mxmlIndexDelete(ix); }
    mxmlFindElement(root, root, NULL, "id", "1", MXML_DESCEND_ALL);
    mxmlFindPath(root, "a/b"); mxmlFindPath(root, "*/b");
    char *out = mxmlSaveAllocString(root, o);
    if (out) {
      size_t len = strlen(out);
      size_t sizes[] = { 0, 1, 2, len ? len - 1 : 0, len, len + 1, len + 2, (size_t)b3 };
      for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t sz = sizes[i];
        char *buf = malloc(sz ? sz : 1);          /* exact size: any write past bufsize is a heap overflow */
        size_t got = mxmlSaveString(root, o, buf, sz);
        if (got) { if (got >= sz || strlen(buf) != got) abort(); }   /* non-zero return must be a terminated string that fits */
        free(buf);
      }
      wr_t w = { malloc(len + 2), len + 2, 0, (size_t)-1 };
      mxmlSaveIO(root, o, wr_cb, &w);
      w.len = 0; w.fail_at = b3;                  /* write error after b3 bytes */
      mxmlSaveIO(root, o, wr_cb, &w);
      free(w.buf);
      int fd = open("/dev/null", O_WRONLY);
      if (fd >= 0) { mxmlSaveFd(root, o, fd); close(fd); }
      mxmlOptionsSetSAXCallback(o, NULL, NULL);
      mxml_node_t *t2 = mxmlLoadString(NULL, o, out); /* round trip */
      if (t2) { walk_tree(t2); mxmlDelete(t2); }
      free(out);
    }
    mxmlDelete(root);
  }
  mxmlOptionsDelete(o);
  free(data); free(g_in);
  if (g_acc == 0xdeadbeef) puts("");
  return 0;
}
