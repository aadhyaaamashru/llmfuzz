/* mxml fuzz harness: byte 0 selects the value type; the rest is the XML document.
   Load -> walk every node through the public getters -> index -> find -> save -> reload. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mxml.h"
static void quiet(void *d, const char *m) { (void)d; (void)m; }
static bool sax(void *d, mxml_node_t *n, mxml_sax_event_t e) { (void)d;
  if (e == MXML_SAX_EVENT_ELEMENT_OPEN || e == MXML_SAX_EVENT_DATA) mxmlRetain(n); return true; }
int main(void) {
  static char buf[1 << 16];
  size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);
  if (n < 2) return 0;
  buf[n] = '\0';
  static const mxml_type_t types[] = { MXML_TYPE_OPAQUE, MXML_TYPE_TEXT, MXML_TYPE_INTEGER, MXML_TYPE_REAL };
  unsigned sel = (unsigned char)buf[0];
  mxml_options_t *o = mxmlOptionsNew();
  mxmlOptionsSetErrorCallback(o, quiet, NULL);
  mxmlOptionsSetTypeValue(o, types[sel & 3]);
  if (sel & 4) mxmlOptionsSetSAXCallback(o, sax, NULL);
  if (sel & 8) mxmlOptionsSetWrapMargin(o, 20);
  mxml_node_t *t = mxmlLoadString(NULL, o, buf + 1);
  if (t) {
    unsigned long acc = 0; int count = 0;
    for (mxml_node_t *x = t; x && count < 20000; x = mxmlWalkNext(x, t, MXML_DESCEND_ALL), count++) {
      const char *s;
      switch (mxmlGetType(x)) {
        case MXML_TYPE_ELEMENT:
          if ((s = mxmlGetElement(x))) acc += strlen(s);
          for (size_t i = 0, c = mxmlElementGetAttrCount(x); i < c; i++) {
            const char *nm = NULL; const char *v = mxmlElementGetAttrByIndex(x, i, &nm);
            if (v) acc += strlen(v); if (nm) acc += strlen(nm);
          }
          break;
        case MXML_TYPE_OPAQUE:  if ((s = mxmlGetOpaque(x))) acc += strlen(s); break;
        case MXML_TYPE_TEXT:    { bool ws; if ((s = mxmlGetText(x, &ws))) acc += strlen(s); } break;
        case MXML_TYPE_INTEGER: acc += (unsigned long)mxmlGetInteger(x); break;
        case MXML_TYPE_REAL:    acc += (unsigned long)(mxmlGetReal(x) != 0.0); break;
        case MXML_TYPE_CDATA:   if ((s = mxmlGetCDATA(x))) acc += strlen(s); break;
        case MXML_TYPE_COMMENT: if ((s = mxmlGetComment(x))) acc += strlen(s); break;
        default: break;
      }
    }
    mxml_index_t *ix = mxmlIndexNew(t, NULL, (sel & 16) ? "id" : NULL);
    if (ix) { mxmlIndexFind(ix, "a", NULL); mxmlIndexReset(ix); while (mxmlIndexEnum(ix)) acc++; mxmlIndexDelete(ix); }
    mxmlFindElement(t, t, "a", "id", NULL, MXML_DESCEND_ALL);
    mxmlFindPath(t, "a/b"); mxmlFindPath(t, "*/b");
    char *out = mxmlSaveAllocString(t, o);
    if (out) {
      char small[64]; mxmlSaveString(t, o, small, sizeof(small));
      mxml_node_t *t2 = mxmlLoadString(NULL, o, out);
      if (t2) mxmlDelete(t2);
      free(out);
    }
    if (sel & 32) { mxml_node_t *c = mxmlGetFirstChild(t); if (c) { mxmlRemove(c); mxmlDelete(c); } }
    mxmlDelete(t);
    if (acc == 0xdeadbeef) puts("");
  }
  mxmlOptionsDelete(o);
  return 0;
}
