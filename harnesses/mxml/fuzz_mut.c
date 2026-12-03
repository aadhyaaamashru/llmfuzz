/* Document-driven tree mutation. Input: byte0 = selector, byte1 = op count (0..31), then 4 bytes per op, then XML.
   Only valid sequences are issued: nodes are re-picked from the live tree before every op, a node is never
   added under itself/its descendants, detached sub-trees and extra references are tracked and dropped before
   the sub-tree that contains them is deleted. */
#include "common.h"
#define MAXT 64
static mxml_node_t *g_det[MAXT]; static int g_ndet;      /* detached sub-tree roots (owned by the harness) */
static mxml_node_t *g_ret[MAXT]; static int g_nret;      /* nodes on which the harness holds an extra reference */
static mxml_node_t *g_root;
static void cust_free(void *d, void *p) { (void)d; free(p); }
static char *cust_save(void *d, mxml_node_t *n) { const char *s = mxmlGetCustom(n); (void)d; return s ? strdup(s) : NULL; }
static bool cust_load(void *d, mxml_node_t *n, const char *s) { (void)d; return n && mxmlSetCustom(n, strdup(s), cust_free, NULL); }
static int count_nodes(mxml_node_t *t) { int c = 0; for (mxml_node_t *x = t; x && c < 4000; x = mxmlWalkNext(x, t, MXML_DESCEND_ALL)) c++; return c; }
static mxml_node_t *pick(mxml_node_t *t, unsigned idx) {
  int c = count_nodes(t); if (!c) return NULL;
  idx %= (unsigned)c;
  mxml_node_t *x = t; while (idx-- && x) x = mxmlWalkNext(x, t, MXML_DESCEND_ALL);
  return x;
}
static bool inside(mxml_node_t *n, mxml_node_t *anc) { for (; n; n = mxmlGetParent(n)) if (n == anc) return true; return false; }
static void forget_subtree(mxml_node_t *sub) {            /* drop harness references into a sub-tree about to be freed */
  int j = 0; for (int i = 0; i < g_nret; i++) if (!inside(g_ret[i], sub)) g_ret[j++] = g_ret[i]; g_nret = j;
}
static void undetach(mxml_node_t *n) { int j = 0; for (int i = 0; i < g_ndet; i++) if (g_det[i] != n) g_det[j++] = g_det[i]; g_ndet = j; }
static const char *aname(unsigned i) { static char b[4][16]; static int k; k = (k + 1) & 3; snprintf(b[k], sizeof(b[k]), "n%u", i % 40); return b[k]; }
int main(void) {
  read_input();
  if (g_n < 3) return 0;
  unsigned sel = g_in[0], nops = g_in[1] & 31;
  if (g_n < 2 + (size_t)nops * 4 + 1) return 0;
  const unsigned char *ops = g_in + 2;
  char *doc = dupz(g_in + 2 + nops * 4, g_n - 2 - nops * 4);
  static const mxml_type_t types[] = { MXML_TYPE_OPAQUE, MXML_TYPE_TEXT, MXML_TYPE_INTEGER, MXML_TYPE_REAL };
  mxml_options_t *o = mxmlOptionsNew();
  mxmlOptionsSetErrorCallback(o, quiet, NULL);
  mxmlOptionsSetTypeValue(o, types[sel & 3]);
  mxmlOptionsSetCustomCallbacks(o, cust_load, cust_save, NULL);
  if (sel & 4) mxmlOptionsSetWrapMargin(o, 10);
  mxml_node_t *t = g_root = mxmlLoadString(NULL, o, doc);
  if (t) {
    for (unsigned i = 0; i < nops; i++) {
      unsigned op = ops[i * 4], a = ops[i * 4 + 1], b = ops[i * 4 + 2], c = ops[i * 4 + 3];
      mxml_node_t *x = pick(t, a), *y; char *s; mxml_index_t *ix;
      if (!x) break;
      switch (op % 18) {
        case 0: mxmlElementSetAttr(x, aname(b), (c & 1) ? "value" : ""); break;
        case 1: mxmlElementSetAttrf(x, aname(b), "%s-%u", "fmt", c); break;
        case 2: mxmlElementClearAttr(x, aname(b)); break;
        case 3: for (unsigned k = 0; k < (b % 40); k++) mxmlElementSetAttr(x, aname(k + c), "v"); break;
        case 4: for (unsigned k = 0; k < (b % 40); k++) mxmlElementClearAttr(x, (c & 1) ? aname(k) : aname(39 - k)); break;
        case 5:
          switch (b % 14) {
            case 0: mxmlNewElement(x, "e"); break;            case 1: mxmlNewText(x, c & 1, "txt"); break;
            case 2: mxmlNewOpaque(x, "opq"); break;           case 3: mxmlNewInteger(x, (long)c - 100); break;
            case 4: mxmlNewReal(x, c / 7.0); break;           case 5: mxmlNewCDATA(x, "cd"); break;
            case 6: mxmlNewComment(x, "cm"); break;           case 7: mxmlNewDirective(x, "pi z"); break;
            case 8: mxmlNewDeclaration(x, "DECL"); break;     case 9: mxmlNewCustom(x, strdup("cust"), cust_free, NULL); break;
            case 10: mxmlNewTextf(x, c & 1, "%u", c); break;  case 11: mxmlNewOpaquef(x, "%s%u", "o", c); break;
            case 12: mxmlNewCDATAf(x, "%u", c); break;        default: mxmlNewCommentf(x, "%u", c); break;
          }
          break;
        case 6:   /* move a node from the tree (or re-attach a detached one) under x, relative to a child */
          if ((b & 1) && g_ndet) { y = g_det[c % g_ndet]; }
          else { y = pick(t, c); }
          if (!y || y == t || inside(x, y)) break;           /* never the root, never under itself */
          { mxml_node_t *child = (b & 2) ? pick(x, 1 + (c >> 2)) : NULL;   /* any node of x's sub-tree or NULL */
            if (child == y) child = NULL;
            undetach(y);
            mxmlAdd(x, (b & 4) ? MXML_ADD_BEFORE : MXML_ADD_AFTER, child, y); }
          break;
        case 7: if (x != t && g_ndet < MAXT) { mxmlRemove(x); g_det[g_ndet++] = x; } break;
        case 8: if (x != t) { forget_subtree(x); mxmlDelete(x); } break;
        case 9: if (g_nret < MAXT) { mxmlRetain(x); g_ret[g_nret++] = x; } break;
        case 10: if (g_nret) { mxmlRelease(g_ret[--g_nret]); } break;        /* count was >= 2, node stays */
        case 11:
          mxmlSetOpaque(x, "so"); mxmlSetOpaquef(x, "%u", c); mxmlSetText(x, c & 1, "st"); mxmlSetTextf(x, false, "%u", c);
          mxmlSetInteger(x, c); mxmlSetReal(x, c * 0.5); mxmlSetCDATA(x, "sc"); mxmlSetCDATAf(x, "%u", c);
          mxmlSetComment(x, "sm"); mxmlSetCommentf(x, "%u", c); mxmlSetDirective(x, "sd"); mxmlSetDirectivef(x, "%u", c);
          mxmlSetDeclaration(x, "sD"); mxmlSetDeclarationf(x, "%u", c); mxmlSetCustom(x, strdup("sC"), cust_free, NULL);
          mxmlSetUserData(x, &g_acc);
          break;
        case 12: mxmlSetElement(x, (c & 1) ? "a" : "renamed"); break;
        case 13: if (g_ndet) { y = g_det[--g_ndet]; forget_subtree(y); mxmlDelete(y); } break;
        case 14: s = mxmlSaveAllocString(x, o); free(s); { char sb[32]; mxmlSaveString(x, o, sb, sizeof(sb)); } break;
        case 15:
          ix = mxmlIndexNew(t, (b & 1) ? "a" : NULL, (b & 2) ? aname(c) : ((b & 4) ? "id" : NULL));
          if (ix) { mxmlIndexFind(ix, (b & 8) ? "a" : NULL, (b & 6) ? "v" : NULL); mxmlIndexReset(ix); while (mxmlIndexEnum(ix)) g_acc++; g_acc += mxmlIndexGetCount(ix); mxmlIndexDelete(ix); }
          break;
        case 16:  /* drop the tree's own reference on a leaf-ish node: count 1 -> 0 deletes it (documented mxmlRelease behaviour) */
          if (x != t && mxmlGetRefCount(x) == 1) { forget_subtree(x); mxmlRelease(x); }
          break;
        default:
          mxmlFindElement(x, t, (b & 1) ? "a" : NULL, (b & 2) ? aname(c) : NULL, (b & 4) ? "v" : NULL, (mxml_descend_t)(c % 3 - 1 + 1 == 0 ? MXML_DESCEND_ALL : (c % 3 == 1 ? MXML_DESCEND_FIRST : MXML_DESCEND_NONE)));
          mxmlWalkPrev(x, t, MXML_DESCEND_ALL); mxmlGetLastChild(x); mxmlGetPrevSibling(x); mxmlGetNextSibling(x); mxmlGetUserData(x);
          touch_node(x);
          break;
      }
    }
    while (g_nret) mxmlRelease(g_ret[--g_nret]);
    walk_tree(t);
    mxmlFindPath(t, "a/b"); mxmlFindPath(t, "*/e");
    { char *s = mxmlSaveAllocString(t, o); if (s) { mxml_node_t *t2 = mxmlLoadString(NULL, o, s); if (t2) mxmlDelete(t2); free(s); } }
    while (g_ndet) { mxml_node_t *d = g_det[--g_ndet]; walk_tree(d); mxmlDelete(d); }
    mxmlDelete(t);
  }
  mxmlOptionsDelete(o);
  free(doc); free(g_in);
  if (g_acc == 0xdeadbeef) puts("");
  return 0;
}
