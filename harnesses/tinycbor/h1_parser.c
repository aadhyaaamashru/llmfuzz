/* tinycbor harness 1: linear-buffer parser API that the first campaign never touched.
 * Input: 4 control bytes, then a CBOR *sequence* (several top-level items).
 * Exercised (documented call sequences only, every CborError checked, nothing used after an error):
 *   cbor_parser_init on each item of the sequence + cbor_value_get_next_byte
 *   cbor_value_map_find_value (+ use of the returned element), cbor_value_text_string_equals
 *   chunk API: begin_string_iteration / get_string_chunk_size / get_{text,byte}_string_chunk
 *              (next aliased and not aliased) / string_iteration_at_end / finish_string_iteration
 *   calculate_string_length, get_string_length, copy_*_string with exact-size heap buffers of size
 *   0, len-1, len, len+1 and NULL, with and without `next` aliasing, dup_*_string
 *   get_array_length / get_map_length, skip_tag, advance_fixed, advance, validate_basic
 *   unchecked + checked integer getters, half-float (raw + as float), float, double, simple, bool
 * Oracles (abort): pointers stay inside the input buffer, all views of a string agree, a manual
 * walk and cbor_value_advance land on the same byte, map_find_value agrees with a reference search.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cbor.h"

#define FAIL(msg) do { fprintf(stderr, "ORACLE-FAIL %s (line %d)\n", msg, __LINE__); abort(); } while (0)
#define STOP   (-1)     /* parse error reported by the library: stop using the iterators */
#define DEPTH  (-2)     /* harness depth limit hit */

static const uint8_t *g_buf, *g_end;
static uint8_t g_ctl[4];
static volatile unsigned g_sink;
static char g_key1[4];
static const char *g_keys[4];

static void check_pos(const CborValue *v)
{
    const uint8_t *p = cbor_value_get_next_byte(v);
    if (p < g_buf || p > g_end) FAIL("iterator outside the input buffer");
}
static void touch(const void *p, size_t n)
{
    const uint8_t *b = p; unsigned s = 0;
    for (size_t i = 0; i < n; i++) s += b[i];
    g_sink += s;
}
static int same_pos(const CborValue *a, const CborValue *b)
{
    return cbor_value_get_next_byte(a) == cbor_value_get_next_byte(b) &&
           a->remaining == b->remaining && a->type == b->type;
}

static CborError copy_str(CborType ty, const CborValue *v, void *buf, size_t *len, CborValue *next)
{
    return ty == CborTextStringType ? cbor_value_copy_text_string(v, buf, len, next)
                                    : cbor_value_copy_byte_string(v, buf, len, next);
}
static CborError dup_str(CborType ty, const CborValue *v, uint8_t **buf, size_t *len, CborValue *next)
{
    return ty == CborTextStringType ? cbor_value_dup_text_string(v, (char **)buf, len, next)
                                    : cbor_value_dup_byte_string(v, buf, len, next);
}
static CborError get_chunk(CborType ty, const CborValue *v, const void **p, size_t *len, CborValue *next)
{
    return ty == CborTextStringType ? cbor_value_get_text_string_chunk(v, (const char **)p, len, next)
                                    : cbor_value_get_byte_string_chunk(v, (const uint8_t **)p, len, next);
}

/* Fully exercises one string item; on success *it is advanced past it. */
static int do_string(CborValue *it, CborType ty)
{
    CborError e;
    bool known = cbor_value_is_length_known(it);
    size_t l1 = 0, clen = 0;

    e = cbor_value_get_string_length(it, &l1);
    if (known ? (e != CborNoError && e != CborErrorDataTooLarge) : e != CborErrorUnknownLength)
        FAIL("get_string_length result");
    e = cbor_value_calculate_string_length(it, &clen);
    if (e) return STOP;
    if (known && l1 != clen) FAIL("get_string_length != calculate_string_length");
    if (clen > (size_t)(g_end - g_buf)) FAIL("string longer than the input");

    /* reference copy, room for the NUL */
    uint8_t *ref = malloc(clen + 1);
    size_t rl = clen + 1;
    CborValue next;
    e = copy_str(ty, it, ref, &rl, &next);
    if (e) FAIL("copy failed after calculate succeeded");
    if (rl != clen || ref[clen] != 0) FAIL("copy length / NUL");
    check_pos(&next);

    /* exact-size buffers around the boundary */
    size_t sizes[5] = { 0, clen ? clen - 1 : 0, clen, clen + 1, g_ctl[0] % (clen + 2) };
    for (int i = 0; i < 5; i++) {
        size_t sz = sizes[i], bl = sz;
        uint8_t *b = malloc(sz);
        CborValue nx;
        e = copy_str(ty, it, b, &bl, &nx);
        if (sz < clen) {
            if (e != CborErrorOutOfMemory) FAIL("short buffer did not report OutOfMemory");
        } else {
            if (e) FAIL("copy into big-enough buffer failed");
            if (bl != clen || memcmp(b, ref, clen)) FAIL("copy contents");
            if (sz > clen && b[clen] != 0) FAIL("missing NUL");
            if (!same_pos(&nx, &next)) FAIL("copy next differs");
        }
        free(b);
    }
    {   /* next aliasing the input iterator */
        size_t bl = clen + 1; uint8_t *b = malloc(bl);
        CborValue al = *it;
        e = copy_str(ty, &al, b, &bl, &al);
        if (e || bl != clen || memcmp(b, ref, clen) || !same_pos(&al, &next)) FAIL("aliased copy");
        free(b);
    }
    {   /* NULL buffer: only updates next / length */
        size_t bl = SIZE_MAX; CborValue nx;
        e = copy_str(ty, it, NULL, &bl, &nx);
        if (e || bl != clen || !same_pos(&nx, &next)) FAIL("NULL-buffer copy");
        bl = SIZE_MAX;
        e = copy_str(ty, it, NULL, &bl, NULL);
        if (e || bl != clen) FAIL("NULL-buffer NULL-next copy");
    }
    {   /* dup, both ways */
        uint8_t *d = NULL; size_t dl = 0; CborValue nx;
        e = dup_str(ty, it, &d, &dl, &nx);
        if (e) FAIL("dup failed");
        if (dl != clen || memcmp(d, ref, clen) || d[clen] != 0 || !same_pos(&nx, &next)) FAIL("dup contents");
        free(d);
        CborValue al = *it; d = NULL;
        e = dup_str(ty, &al, &d, &dl, &al);
        if (e || dl != clen || memcmp(d, ref, clen) || !same_pos(&al, &next)) FAIL("aliased dup");
        free(d);
        d = NULL;
        e = dup_str(ty, it, &d, &dl, NULL);
        if (e || dl != clen) FAIL("dup NULL next");
        free(d);
    }
    /* chunk API, next aliased (variant 0) or separate (variant 1) */
    for (int variant = 0; variant < 2; variant++) {
        CborValue ci = *it;
        size_t tot = 0;
        e = cbor_value_begin_string_iteration(&ci);
        if (e) FAIL("begin_string_iteration");
        {   /* peek at the first chunk without moving (next == NULL is documented) */
            const void *pp = NULL; size_t pn = 0;
            e = get_chunk(ty, &ci, &pp, &pn, NULL);
            if (e == CborNoError) {
                if ((const uint8_t *)pp < g_buf || pn > (size_t)(g_end - (const uint8_t *)pp)) FAIL("peeked chunk outside the buffer");
                touch(pp, pn);
            } else if (e != CborErrorNoMoreStringChunks) FAIL("peek failed after calculate succeeded");
        }
        for (;;) {
            size_t sz = 0, n = 0;
            const void *p = NULL;
            CborError es = cbor_value_get_string_chunk_size(&ci, &sz);
            if (variant == 0) {
                e = get_chunk(ty, &ci, &p, &n, &ci);
            } else {
                CborValue nx;
                e = get_chunk(ty, &ci, &p, &n, &nx);
                ci = nx;
            }
            if (e == CborErrorNoMoreStringChunks) {
                if (es != CborErrorNoMoreStringChunks) FAIL("chunk_size disagrees at end");
                break;
            }
            if (e) FAIL("chunk failed after calculate succeeded");
            if (es || sz != n) FAIL("chunk_size disagrees");
            if ((const uint8_t *)p < g_buf || (const uint8_t *)p > g_end || n > (size_t)(g_end - (const uint8_t *)p))
                FAIL("chunk outside the input buffer");
            touch(p, n);
            if (n > clen - tot) FAIL("chunks longer than calculated length");
            if (memcmp(p, ref + tot, n)) FAIL("chunk contents differ from copy");
            tot += n;
            check_pos(&ci);
        }
        if (tot != clen) FAIL("chunk total");
        if (!cbor_value_string_iteration_at_end(&ci)) FAIL("string_iteration_at_end");
        e = cbor_value_finish_string_iteration(&ci);
        if (e) FAIL("finish_string_iteration failed although copy succeeded");
        if (!same_pos(&ci, &next)) FAIL("chunk iteration ends elsewhere");
    }
    /* text_string_equals */
    {
        bool eq = false;
        for (int k = 0; k < 4; k++) {
            e = cbor_value_text_string_equals(it, g_keys[k], &eq);
            if (e) FAIL("text_string_equals failed on a readable string");
            bool want = ty == CborTextStringType && strlen(g_keys[k]) == clen && !memcmp(g_keys[k], ref, clen);
            if (eq != want) FAIL("text_string_equals result");
        }
        if (ty == CborTextStringType && !memchr(ref, 0, clen)) {
            e = cbor_value_text_string_equals(it, (const char *)ref, &eq);
            if (e || !eq) FAIL("text_string_equals(self)");
            if (clen) {
                ref[clen - 1] ^= 1;
                if (ref[clen - 1]) {
                    e = cbor_value_text_string_equals(it, (const char *)ref, &eq);
                    if (e || eq) FAIL("text_string_equals(different)");
                }
            }
        }
    }
    free(ref);
    *it = next;
    return 0;
}

static void do_scalar(const CborValue *it, CborType ty)
{
    switch (ty) {
    case CborIntegerType: {
        uint64_t raw = 0, u = 0; int64_t i64 = 0, c64 = 0; int i = 0, ci = 0;
        cbor_value_get_raw_integer(it, &raw);
        cbor_value_get_int64(it, &i64);
        cbor_value_get_int(it, &i);
        if (cbor_value_is_unsigned_integer(it)) {
            if (cbor_value_is_negative_integer(it)) FAIL("unsigned and negative");
            cbor_value_get_uint64(it, &u);
            if (u != raw) FAIL("uint64 != raw");
        }
        CborError e1 = cbor_value_get_int64_checked(it, &c64);
        CborError e2 = cbor_value_get_int_checked(it, &ci);
        if (e1 == CborNoError && c64 != i64) FAIL("int64_checked != int64");
        if (e2 == CborNoError && (ci != i || e1)) FAIL("int_checked != int");
        if ((e1 && e1 != CborErrorDataTooLarge) || (e2 && e2 != CborErrorDataTooLarge)) FAIL("checked getter error");
        g_sink += (unsigned)raw + (unsigned)i64 + (unsigned)i;
        break;
    }
    case CborTagType: { CborTag t = 0; cbor_value_get_tag(it, &t); g_sink += (unsigned)t; break; }
    case CborSimpleType: { uint8_t s = 0; cbor_value_get_simple_type(it, &s); g_sink += s; break; }
    case CborBooleanType: { bool b = false; cbor_value_get_boolean(it, &b); g_sink += b; break; }
    case CborHalfFloatType: {
        uint16_t h = 0; float f = 0;
        cbor_value_get_half_float(it, &h);
        if (cbor_value_get_half_float_as_float(it, &f)) FAIL("half_float_as_float");
        g_sink += h + (f > 0);
        break;
    }
    case CborFloatType: { float f = 0; cbor_value_get_float(it, &f); g_sink += f > 0; break; }
    case CborDoubleType: { double d = 0; cbor_value_get_double(it, &d); g_sink += d > 0; break; }
    default: break;
    }
}

/* Reference map search with documented primitives only.
 * returns 0 = not found, 1 = found (*pos = first byte of the value), -1 = parse error */
static int ref_find(const CborValue *map, const char *key, const uint8_t **pos)
{
    CborValue k;
    size_t keylen = strlen(key);
    if (cbor_value_enter_container(map, &k)) return -1;
    while (!cbor_value_at_end(&k)) {
        if (cbor_value_skip_tag(&k)) return -1;
        if (cbor_value_is_text_string(&k)) {
            char *d = NULL; size_t dl = 0;
            if (cbor_value_dup_text_string(&k, &d, &dl, &k)) return -1;
            int match = dl == keylen && !memcmp(d, key, dl);
            free(d);
            if (match) { *pos = cbor_value_get_next_byte(&k); return 1; }
        } else {
            if (cbor_value_advance(&k)) return -1;
        }
        if (cbor_value_skip_tag(&k)) return -1;
        if (cbor_value_advance(&k)) return -1;
    }
    return 0;
}

static void use_element(const CborValue *el, const CborValue *map, const CborValue *map_adv, int map_adv_ok)
{
    CborType ty = cbor_value_get_type(el);
    check_pos(el);
    do_scalar(el, ty);
    if (ty == CborTextStringType || ty == CborByteStringType) {
        size_t n = 0;
        if (cbor_value_calculate_string_length(el, &n) == CborNoError) {
            uint8_t *b = malloc(n); size_t bl = n;
            if (copy_str(ty, el, b, &bl, NULL) != CborNoError || bl != n) FAIL("element copy");
            touch(b, n);
            free(b);
        }
    }
    bool eq;
    if (ty != CborTagType)
        if (cbor_value_text_string_equals(el, "a", &eq) != CborNoError && ty != CborTextStringType)
            FAIL("text_string_equals on a non-string element");
    /* keep iterating from the found element to the end of the map, then leave the map with it */
    CborValue e2 = *el;
    CborError e = CborNoError;
    int steps = 0;
    while (!e && !cbor_value_at_end(&e2) && steps++ < 4096) {
        e = cbor_value_advance(&e2);
        if (!e) check_pos(&e2);
    }
    if (!e && cbor_value_at_end(&e2) && map_adv_ok) {
        CborValue m = *map;
        e = cbor_value_leave_container(&m, &e2);
        if (e) FAIL("leave_container with the map_find_value iterator failed");
        if (!same_pos(&m, map_adv)) FAIL("leave_container with the map_find_value iterator ends elsewhere");
    }
}

static int walk(CborValue *it, int depth, size_t *count)
{
    int prev_was_tag = 0;
    while (!cbor_value_at_end(it)) {
        CborType ty = cbor_value_get_type(it);
        CborError e;
        int rc = 0;
        if (ty == CborInvalidType) FAIL("invalid type on an iterator that is not at end and reported no error");
        check_pos(it);
        if (count) ++*count;

        /* independent view: the library's own skip */
        CborValue adv = *it;
        CborError eadv = CborErrorUnknownType;
        int have_adv = depth < 3;
        if (have_adv) {
            eadv = cbor_value_advance(&adv);
            CborError ev = cbor_value_validate_basic(it);
            if (ev != eadv) FAIL("validate_basic != advance");
        }
        CborValue start = *it;

        if (ty != CborTagType && ty != CborTextStringType && ty != CborByteStringType) {
            bool eq = true;
            e = cbor_value_text_string_equals(it, g_keys[0], &eq);
            if (e || eq) FAIL("text_string_equals on a non-string");
        }

        if (ty == CborArrayType || ty == CborMapType) {
            size_t declared = 0, seen = 0;
            bool known = cbor_value_is_length_known(it);
            e = ty == CborArrayType ? cbor_value_get_array_length(it, &declared)
                                    : cbor_value_get_map_length(it, &declared);
            if (known ? (e != CborNoError && e != CborErrorDataTooLarge) : e != CborErrorUnknownLength)
                FAIL("container length result");
            if (ty == CborMapType) {
                for (int k = 0; k < 4 && rc == 0; k++) {
                    CborValue el;
                    const uint8_t *pos = NULL;
                    int want = ref_find(it, g_keys[k], &pos);
                    e = cbor_value_map_find_value(it, g_keys[k], &el);
                    if (e) {
                        if (want >= 0) FAIL("map_find_value failed, reference search did not");
                        rc = STOP;
                        break;
                    }
                    if (want < 0) FAIL("reference search failed, map_find_value did not");
                    if (cbor_value_is_valid(&el) != (want == 1)) FAIL("map_find_value found/not-found");
                    if (want == 1) {
                        if (cbor_value_get_next_byte(&el) != pos) FAIL("map_find_value element position");
                        use_element(&el, it, &adv, have_adv && eadv == CborNoError);
                    }
                }
            }
            if (rc == 0) {
                if (depth >= 96) {
                    rc = DEPTH;
                } else {
                    CborValue in;
                    e = cbor_value_enter_container(it, &in);
                    if (e) {
                        rc = STOP;
                    } else {
                        rc = walk(&in, depth + 1, &seen);
                        if (rc == 0) {
                            /* walk() returns 0 only with `in` at end, as leave_container requires */
                            e = cbor_value_leave_container(it, &in);
                            if (e) rc = STOP;
                            else if (known && seen != (ty == CborMapType ? 2 * declared : declared))
                                FAIL("declared container length != items walked");
                        }
                    }
                }
            }
        } else if (ty == CborTextStringType || ty == CborByteStringType) {
            rc = do_string(it, ty);
        } else {
            do_scalar(it, ty);
            if (ty == CborTagType) {
                if (count) --*count;            /* tags are not items */
                if (!prev_was_tag) {            /* once per tag chain (keeps the harness linear) */
                    CborValue sk = *it;
                    bool eq;
                    e = cbor_value_skip_tag(&sk);
                    if (e == CborNoError) {
                        if (cbor_value_is_tag(&sk)) FAIL("skip_tag left a tag");
                        check_pos(&sk);
                    }
                    sk = *it;
                    (void)cbor_value_text_string_equals(&sk, g_keys[0], &eq);   /* tagged strings are documented input */
                }
            }
            e = cbor_value_advance_fixed(it);
            if (e) rc = STOP;
        }

        prev_was_tag = ty == CborTagType;
        if (rc == 0) {
            check_pos(it);
            if (have_adv) {
                if (eadv) FAIL("manual walk succeeded but cbor_value_advance failed");
                if (!same_pos(&adv, it)) FAIL("manual walk and cbor_value_advance disagree");
            }
        } else {
            if (rc == STOP && have_adv && eadv == CborNoError && ty != CborTagType) {
                (void)start;
                FAIL("cbor_value_advance succeeded but manual walk hit a parse error");
            }
            return rc;
        }
    }
    return 0;
}

int main(void)
{
    static uint8_t in[1 << 16];
    size_t n = fread(in, 1, sizeof(in), stdin);
    if (n < 5) return 0;
    memcpy(g_ctl, in, 4);
    size_t len = n - 4;
    uint8_t *heap = malloc(len);                 /* exact size: ASan sees a 1-byte over-read */
    memcpy(heap, in + 4, len);
    g_buf = heap; g_end = heap + len;

    g_key1[0] = g_ctl[2] ? (char)g_ctl[2] : 'k';
    g_key1[1] = (char)g_ctl[3];
    g_key1[2] = 0;
    g_keys[0] = "a"; g_keys[1] = ""; g_keys[2] = "abcdefgh"; g_keys[3] = g_key1;

    const uint8_t *p = heap;
    for (int item = 0; item < 48 && p < g_end; item++) {
        CborParser parser;
        CborValue it;
        if (cbor_parser_init(p, (size_t)(g_end - p), 0, &parser, &it) != CborNoError)
            break;
        if (walk(&it, 0, NULL) != 0)
            break;
        const uint8_t *nb = cbor_value_get_next_byte(&it);
        if (nb <= p || nb > g_end) FAIL("get_next_byte after a complete top-level item");
        p = nb;
    }
    free(heap);
    return 0;
}
