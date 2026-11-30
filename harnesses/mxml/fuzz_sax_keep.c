/* SAX harness with an application-side "kept nodes" list.
   Input: byte0 = selector, rest = XML document.
   The SAX callbacks are the two callbacks printed in doc/body.md ("SAX (Stream) Loading of Documents"):
     policy 0: retain every node except on ELEMENT_CLOSE            (doc example 1)
     policy 1: retain selected elements, declarations, directives, and data whose parent is retained (doc example 2)
     policy 2: retain only declarations and directives
     policy 3: retain nothing
   Whenever the callback retains a node whose whole ancestor chain it has also retained, it remembers the
   pointer. The application therefore holds one reference on that node and on every ancestor, so after a
   SUCCESSFUL load (non-NULL return) each remembered node must still be alive. They are only read after a
   successful load, and never released by the harness (the tree is freed with mxmlDelete as in the docs). */
#include "common.h"
#define KEPT ((void *)1)
typedef struct { mxml_node_t *n[512]; int cnt; int policy; } keep_t;
static bool wanted(const char *e) {
  static const char * const names[] = { "html", "head", "title", "body", "h1", "h2", "h3", "h4", "h5", "h6", "a", "b" };
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) if (!strcmp(e, names[i])) return true;
  return false;
}
static bool sax(void *d, mxml_node_t *node, mxml_sax_event_t ev) {
  keep_t *k = d; bool retain = false;
  if (!node) return true;
  switch (k->policy) {
    case 0: retain = ev != MXML_SAX_EVENT_ELEMENT_CLOSE; break;
    case 1:
      if (ev == MXML_SAX_EVENT_ELEMENT_OPEN) { const char *e = mxmlGetElement(node); retain = e && wanted(e); }
      else if (ev == MXML_SAX_EVENT_DECLARATION || ev == MXML_SAX_EVENT_DIRECTIVE) retain = true;
      else if (ev == MXML_SAX_EVENT_DATA) retain = mxmlGetRefCount(mxmlGetParent(node)) > 1;
      break;
    case 2: retain = ev == MXML_SAX_EVENT_DECLARATION || ev == MXML_SAX_EVENT_DIRECTIVE; break;
    default: break;
  }
  if (retain) {
    mxml_node_t *p = mxmlGetParent(node);
    mxmlRetain(node);
    if (!p || mxmlGetUserData(p) == KEPT) {      /* we hold a reference on every ancestor too */
      mxmlSetUserData(node, KEPT);
      if (k->cnt < 512) k->n[k->cnt++] = node;
    }
  }
  return true;
}
int main(void) {
  read_input();
  if (g_n < 2) return 0;
  static const mxml_type_t types[] = { MXML_TYPE_OPAQUE, MXML_TYPE_TEXT, MXML_TYPE_INTEGER, MXML_TYPE_REAL };
  unsigned sel = g_in[0];
  char *doc = dupz(g_in + 1, g_n - 1);
  keep_t k; memset(&k, 0, sizeof(k)); k.policy = (sel >> 2) & 3;
  mxml_options_t *o = mxmlOptionsNew();
  mxmlOptionsSetErrorCallback(o, quiet, NULL);
  mxmlOptionsSetTypeValue(o, types[sel & 3]);
  mxmlOptionsSetSAXCallback(o, sax, &k);
  mxml_node_t *t = mxmlLoadString(NULL, o, doc);
  if (t) {
    /* load succeeded: every node we hold a reference on (with all its ancestors) must be alive */
    for (int i = 0; i < k.cnt; i++) touch_node(k.n[i]);
    walk_tree(t);
    mxmlFindElement(t, t, "title", NULL, NULL, MXML_DESCEND_ALL);
    char *out = mxmlSaveAllocString(t, o);
    free(out);
    mxmlDelete(t);
  }
  mxmlOptionsDelete(o);
  free(doc); free(g_in);
  if (g_acc == 0xdeadbeef) puts("");
  return 0;
}
