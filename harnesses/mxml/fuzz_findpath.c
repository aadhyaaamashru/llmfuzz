/* mxmlFindPath() result fed to other documented node-tree APIs.
   Input: byte0 = selector, then the XML document; an optional 0x1e byte separates a second XML fragment.
   doc comments relied on:
     mxmlFindPath (mxml-search.c): "The first child node of the found node is returned if the given node has
                   children and the first child is a value node."
     mxmlIndexNew (mxml-index.c):  "This function creates a new index for XML tree `node`. ... If both `element`
                   and `attr` are `NULL`, then the index will contain a sorted list of the elements in the node tree."
     mxmlIndexFind:                "Find the next matching node" (element name, value may be NULL)
     mxmlLoadString (mxml-file.c): "The nodes in the specified file are added to the specified node `top`"  */
#include "common.h"
int main(void) {
  read_input();
  if (g_n < 2) return 0;
  static const mxml_type_t types[] = { MXML_TYPE_OPAQUE, MXML_TYPE_TEXT, MXML_TYPE_INTEGER, MXML_TYPE_REAL };
  static const char * const paths[] = { "a", "a/b", "*/b", "*/item", "config/items", "r/*/v", "*/a", "doc/body" };
  unsigned sel = g_in[0];
  unsigned char *sep = memchr(g_in + 1, 0x1e, g_n - 1);
  size_t dlen = sep ? (size_t)(sep - (g_in + 1)) : g_n - 1;
  char *doc = dupz(g_in + 1, dlen);
  char *frag = sep ? dupz(sep + 1, g_n - 1 - dlen - 1) : dupz((const unsigned char *)"<x>y</x>", 8);
  mxml_options_t *o = mxmlOptionsNew();
  mxmlOptionsSetErrorCallback(o, quiet, NULL);
  mxmlOptionsSetTypeValue(o, types[sel & 3]);
  mxml_node_t *t = mxmlLoadString(NULL, o, doc);
  if (t) {
    mxml_node_t *node = mxmlFindPath(t, paths[(sel >> 2) & 7]);
    if (node) {
      mxml_index_t *ix;
      touch_node(node);
      switch ((sel >> 5) & 3) {
        case 0:   /* index the sub-tree found by path, look an element up by name */
          if ((ix = mxmlIndexNew(node, NULL, NULL)) != NULL) {
            mxmlIndexFind(ix, "item", NULL);
            mxmlIndexReset(ix); while (mxmlIndexEnum(ix)) g_acc++;
            mxmlIndexDelete(ix);
          }
          break;
        case 1:   /* filtered indexes */
          if ((ix = mxmlIndexNew(node, "item", NULL)) != NULL) { mxmlIndexFind(ix, "item", NULL); mxmlIndexDelete(ix); }
          if ((ix = mxmlIndexNew(node, NULL, "id")) != NULL) { mxmlIndexFind(ix, "item", "1"); mxmlIndexFind(ix, NULL, "1"); mxmlIndexDelete(ix); }
          break;
        case 2:   /* load a second fragment under the node found by path */
          mxmlLoadString(node, o, frag);
          break;
        default:  /* other consumers */
          mxmlFindElement(node, node, "item", "id", NULL, MXML_DESCEND_ALL);
          mxmlFindPath(node, "item");
          { char *s = mxmlSaveAllocString(node, o); free(s); }
          mxmlElementSetAttr(node, "k", "v"); mxmlElementGetAttr(node, "k"); mxmlElementClearAttr(node, "k");
          mxmlSetOpaque(node, "o"); mxmlSetText(node, true, "t"); mxmlSetInteger(node, 7); mxmlSetReal(node, 1.5);
          mxmlSetElement(node, "renamed"); mxmlSetCDATA(node, "c"); mxmlSetComment(node, "c");
          mxmlNewElement(node, "child");
          walk_tree(node);
          break;
      }
    }
    walk_tree(t);
    { char *s = mxmlSaveAllocString(t, o); free(s); }
    mxmlDelete(t);
  }
  mxmlOptionsDelete(o);
  free(doc); free(frag); free(g_in);
  if (g_acc == 0xdeadbeef) puts("");
  return 0;
}
