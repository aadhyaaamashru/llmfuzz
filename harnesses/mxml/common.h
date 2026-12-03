/* shared helpers for the r2/mxml_ext harnesses */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "mxml.h"
#define MAXIN (1 << 16)
static unsigned char *g_in; static size_t g_n;
static void read_input(void) {
  static unsigned char tmp[MAXIN];
  g_n = fread(tmp, 1, sizeof(tmp), stdin);
  g_in = malloc(g_n ? g_n : 1);                 /* exact-size heap copy */
  memcpy(g_in, tmp, g_n);
}
/* exact-size NUL-terminated heap copy of [p, p+len) */
static char *dupz(const unsigned char *p, size_t len) {
  char *s = malloc(len + 1); memcpy(s, p, len); s[len] = '\0'; return s;
}
static void quiet(void *d, const char *m) { (void)d; (void)m; }
static unsigned long g_acc;
static void touch_node(mxml_node_t *x) {
  const char *s; bool ws;
  switch (mxmlGetType(x)) {
    case MXML_TYPE_ELEMENT:
      if ((s = mxmlGetElement(x))) g_acc += strlen(s);
      for (size_t i = 0, c = mxmlElementGetAttrCount(x); i < c; i++) {
        const char *nm = NULL; const char *v = mxmlElementGetAttrByIndex(x, i, &nm);
        if (v) g_acc += strlen(v);
        if (nm) { g_acc += strlen(nm); if (mxmlElementGetAttr(x, nm) != v) abort(); }
      }
      /* documented convenience: value getters on an element read its first child */
      if ((s = mxmlGetOpaque(x))) g_acc += strlen(s);
      if ((s = mxmlGetText(x, &ws))) g_acc += strlen(s);
      g_acc += (unsigned long)mxmlGetInteger(x) + (mxmlGetReal(x) != 0.0);
      break;
    case MXML_TYPE_OPAQUE:  if ((s = mxmlGetOpaque(x))) g_acc += strlen(s); break;
    case MXML_TYPE_TEXT:    if ((s = mxmlGetText(x, &ws))) g_acc += strlen(s) + ws; break;
    case MXML_TYPE_INTEGER: g_acc += (unsigned long)mxmlGetInteger(x); break;
    case MXML_TYPE_REAL:    g_acc += (unsigned long)(mxmlGetReal(x) != 0.0); break;
    case MXML_TYPE_CDATA:   if ((s = mxmlGetCDATA(x))) g_acc += strlen(s); break;
    case MXML_TYPE_COMMENT: if ((s = mxmlGetComment(x))) g_acc += strlen(s); break;
    case MXML_TYPE_DECLARATION: if ((s = mxmlGetDeclaration(x))) g_acc += strlen(s); break;
    case MXML_TYPE_DIRECTIVE:   if ((s = mxmlGetDirective(x))) g_acc += strlen(s); break;
    case MXML_TYPE_CUSTOM:  if ((s = mxmlGetCustom(x))) g_acc += strlen(s); break;
    default: break;
  }
  g_acc += mxmlGetRefCount(x);
}
static int walk_tree(mxml_node_t *t) {
  int count = 0; mxml_node_t *last = NULL;
  for (mxml_node_t *x = t; x && count < 20000; x = mxmlWalkNext(x, t, MXML_DESCEND_ALL), count++) { touch_node(x); last = x; }
  int back = 0;
  for (mxml_node_t *x = last; x && back < 20000; x = mxmlWalkPrev(x, t, MXML_DESCEND_ALL), back++) g_acc += (unsigned long)mxmlGetType(x);
  return count;
}
