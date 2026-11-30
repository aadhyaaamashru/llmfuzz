/* tinycbor harness 2: text conversions on a linear buffer through the stream-callback API.
 * Input: 4 control bytes, then a CBOR sequence.
 *   cbor_value_to_pretty_stream with a user CborStreamFunction (exact-size heap formatting buffer,
 *   optional injected CborErrorIO after N calls) for several CborPrettyFlags combinations,
 *   cbor_value_to_json_advance into open_memstream and into an unbuffered /dev/full FILE
 *   (every fprintf fails -> CborErrorIO paths) for all CborToJsonFlags, cbor_value_validate.
 * Oracle: a conversion that reports CborNoError must leave the iterator exactly where
 * cbor_value_advance leaves it.
 */
#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cbor.h"
#include "cborjson.h"

#define FAIL(msg) do { fprintf(stderr, "ORACLE-FAIL %s (line %d)\n", msg, __LINE__); abort(); } while (0)

struct sink { char *buf; size_t len, cap; long calls, budget; };

static CborError sink_fn(void *token, const char *fmt, ...)
{
    struct sink *s = token;
    va_list ap;
    if (s->budget >= 0 && s->calls >= s->budget)
        return CborErrorIO;
    s->calls++;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) return CborErrorIO;
    char *tmp = malloc((size_t)n + 1);          /* exact size */
    va_start(ap, fmt);
    vsnprintf(tmp, (size_t)n + 1, fmt, ap);
    va_end(ap);
    if (s->len + (size_t)n + 1 > s->cap) {
        s->cap = (s->len + (size_t)n + 1) * 2;
        s->buf = realloc(s->buf, s->cap);
    }
    memcpy(s->buf + s->len, tmp, (size_t)n + 1);
    s->len += (size_t)n;
    free(tmp);
    return CborNoError;
}

/* FILE whose write() starts failing after `budget` bytes (unbuffered, so every fprintf sees it) */
struct limited { size_t budget; };
static ssize_t limited_write(void *cookie, const char *buf, size_t size)
{
    struct limited *l = cookie;
    (void)buf;
    if (size > l->budget) { l->budget = 0; return 0; }
    l->budget -= size;
    return (ssize_t)size;
}

static const uint8_t *g_buf, *g_end;

static void check_after(const char *what, CborError e, const CborValue *v, CborError eadv, const CborValue *adv,
                        const char *text)
{
    const uint8_t *p = cbor_value_get_next_byte(v);
    if (p < g_buf || p > g_end) FAIL("iterator outside the input buffer");
    if (e != CborNoError || eadv == CborErrorNestingTooDeep)
        return;
    /* Known non-memory quirk (reported separately): when the 1024-level limit is hit on a tag chain the
     * pretty printer prints this marker and returns CborNoError WITHOUT consuming the tagged item. */
    if (text && strstr(text, "<nesting too deep, recursion stopped>"))
        return;
    if (eadv != CborNoError) { fprintf(stderr, "%s: ", what); FAIL("conversion succeeded but cbor_value_advance fails"); }
    if (p != cbor_value_get_next_byte(adv) || v->remaining != adv->remaining || v->type != adv->type) {
        fprintf(stderr, "%s: ", what);
        FAIL("conversion and cbor_value_advance end at different places");
    }
}

int main(void)
{
    static uint8_t in[1 << 16];
    size_t n = fread(in, 1, sizeof(in), stdin);
    if (n < 5) return 0;
    uint32_t ctl;
    memcpy(&ctl, in, 4);
    size_t len = n - 4;
    uint8_t *heap = malloc(len);
    memcpy(heap, in + 4, len);
    g_buf = heap; g_end = heap + len;

    FILE *full = fopen("/dev/full", "w");
    if (full) setvbuf(full, NULL, _IONBF, 0);

    const int pflags[3] = { (int)(ctl & 0x107), 0x107, 0 };
    const int jflags[3] = { (int)((ctl >> 8) & 0xf), 0xf, CborConvertAddMetadata | CborConvertTagsToObjects };

    const uint8_t *p = heap;
    for (int item = 0; item < 16 && p < g_end; item++) {
        CborParser parser;
        CborValue it;
        if (cbor_parser_init(p, (size_t)(g_end - p), 0, &parser, &it) != CborNoError)
            break;

        /* reference: skip the tags, then the tagged item (cbor_value_advance alone only skips one tag head) */
        CborValue adv = it;
        CborError eadv = CborNoError;
        while (!eadv && cbor_value_is_tag(&adv))
            eadv = cbor_value_advance_fixed(&adv);
        if (!eadv)
            eadv = cbor_value_advance(&adv);

        CborValue v = it;
        (void)cbor_value_validate(&v, ctl);
        v = it;
        (void)cbor_value_validate(&v, (uint32_t)CborValidateStrictest);

        for (int i = 0; i < 3; i++) {
            struct sink s = { NULL, 0, 0, 0, -1 };
            v = it;
            CborError e = cbor_value_to_pretty_stream(sink_fn, &s, &v, pflags[i]);
            check_after("pretty", e, &v, eadv, &adv, s.buf);
            long total = s.calls;
            free(s.buf);
            if (i == 0 && total > 0) {
                /* same conversion, the stream fails part-way */
                struct sink s2 = { NULL, 0, 0, 0, (long)((ctl >> 16) % (unsigned long)(total + 1)) };
                v = it;
                e = cbor_value_to_pretty_stream(sink_fn, &s2, &v, pflags[i]);
                if (e == CborNoError && s2.budget < total) FAIL("stream error was swallowed");
                free(s2.buf);
            }
        }
        for (int i = 0; i < 3; i++) {
            char *out = NULL; size_t outlen = 0;
            FILE *f = open_memstream(&out, &outlen);
            if (!f) break;
            v = it;
            CborError e = cbor_value_to_json_advance(f, &v, jflags[i]);
            fclose(f);
            check_after("json", e, &v, eadv, &adv, out);
            free(out);
            {   /* same conversion into a FILE that fails after a few bytes: CborErrorIO / cleanup paths */
                struct limited lim = { (size_t)((ctl >> 20) + (unsigned)i * 7) % (outlen + 2) };
                cookie_io_functions_t io = { NULL, limited_write, NULL, NULL };
                FILE *lf = fopencookie(&lim, "w", io);
                if (lf) {
                    setvbuf(lf, NULL, _IONBF, 0);
                    v = it;
                    (void)cbor_value_to_json_advance(lf, &v, jflags[i]);
                    fclose(lf);
                }
            }
            if (full) {
                v = it;
                e = cbor_value_to_json_advance(full, &v, jflags[i]);
                if (e == CborNoError) FAIL("JSON conversion into a failing FILE reported success");
            }
        }
        if (full) {
            v = it;
            (void)cbor_value_to_pretty_advance_flags(full, &v, pflags[0]);
        }

        if (eadv != CborNoError)
            break;
        const uint8_t *nb = cbor_value_get_next_byte(&adv);
        if (nb <= p || nb > g_end) FAIL("get_next_byte after advance");
        p = nb;
    }
    if (full) fclose(full);
    free(heap);
    return 0;
}
