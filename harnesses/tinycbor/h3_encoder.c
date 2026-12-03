/* tinycbor harness 3: the encoder, with attacker-chosen (small) exact-size heap output buffers.
 * Input: 4 control bytes, then payload.
 *   ctl[0] bit0     0 = TRANSCODE: payload is a CBOR sequence, decoded and re-encoded
 *                   1 = OPS:       payload is a little program of encoder calls
 *   ctl[0] bits1..  option bits (see OPT_*)
 *   ctl[1], ctl[2]  output buffer size S = ctl[1] | (ctl[2] & 3) << 8   (0..1023)
 * Checked invariants (abort):
 *   - ASan redzone on the exact-size buffer: the encoder never writes past S bytes
 *   - after CborErrorOutOfMemory, a second run with S + cbor_encoder_get_extra_bytes_needed()
 *     bytes succeeds and uses exactly that many bytes; a buffer that was big enough is refilled
 *     identically at exact size and reports extra == used - size for a smaller one
 *   - output of a clean run is well-formed CBOR with shortest-form integers
 *   - TRANSCODE: decode -> encode -> decode prints identically (cbor_value_to_pretty_stream)
 *   - cbor_encoder_init_writer produces the same bytes as the linear-buffer encoder
 * Only CborErrorOutOfMemory is continued past (documented); any other error ends the run.
 */
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cbor.h"

#define FAIL(msg) do { fprintf(stderr, "ORACLE-FAIL %s (line %d)\n", msg, __LINE__); abort(); } while (0)

enum { OPT_FORCE_INDEF = 2, OPT_CHECKED = 4, OPT_USE_INT = 8, OPT_HALF_AS_FLOAT = 16, OPT_STRINGZ = 32 };

static unsigned g_opt;

struct run {
    int oom;            /* saw CborErrorOutOfMemory */
    int fatal;          /* other encoder error (CborError) */
    int parse_stop;     /* TRANSCODE: decoder error, encoding abandoned */
    int raw;            /* OPS: cbor_encode_raw used */
    int shaky;          /* OPS: stream known to be semantically incomplete (dangling tag, odd map) */
};

static int enc_err(struct run *r, CborError e)
{
    if (e == CborNoError) return 0;
    if (e == CborErrorOutOfMemory) { r->oom = 1; return 0; }
    r->fatal = (int)e;
    return -1;
}

/* ---------- growable byte sink used by the writer-callback encoder ---------- */
struct vec { uint8_t *p; size_t len, cap; };
static CborError vec_writer(void *token, const void *data, size_t len, CborEncoderAppendType t)
{
    struct vec *v = token;
    (void)t;
    if (v->len + len > v->cap) {
        v->cap = (v->len + len) * 2 + 16;
        v->p = realloc(v->p, v->cap);
    }
    if (len) memcpy(v->p + v->len, data, len);
    v->len += len;
    return CborNoError;
}

/* ---------- pretty printing to a string (for the round-trip oracle) ---------- */
struct sink { char *buf; size_t len, cap; };
static CborError sink_fn(void *token, const char *fmt, ...)
{
    struct sink *s = token;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) return CborErrorIO;
    if (s->len + (size_t)n + 1 > s->cap) {
        s->cap = (s->len + (size_t)n + 1) * 2;
        s->buf = realloc(s->buf, s->cap);
    }
    va_start(ap, fmt);
    vsnprintf(s->buf + s->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    s->len += (size_t)n;
    return CborNoError;
}

/* pretty-prints a whole sequence; returns 0 on success */
static int pretty_seq(const uint8_t *buf, size_t len, struct sink *s, int max_items, uint32_t vflags, int *items)
{
    const uint8_t *p = buf, *end = buf + len;
    *items = 0;
    while (p < end && *items < max_items) {
        CborParser parser; CborValue it;
        if (cbor_parser_init(p, (size_t)(end - p), 0, &parser, &it)) return -1;
        if (vflags != UINT32_MAX && cbor_value_validate(&it, vflags)) return -2;
        if (cbor_value_to_pretty_stream(sink_fn, s, &it, 0)) return -1;
        sink_fn(s, "\n");
        const uint8_t *nb = cbor_value_get_next_byte(&it);
        if (nb <= p || nb > end) FAIL("pretty_seq position");
        p = nb;
        ++*items;
    }
    return p == end ? 0 : 1;
}

/* ====================== TRANSCODE ====================== */
static int transcode(CborValue *it, CborEncoder *enc, int depth, struct run *r)
{
    CborType ty = cbor_value_get_type(it);
    CborError e;
    switch (ty) {
    case CborTagType: {
        CborTag t = 0;
        cbor_value_get_tag(it, &t);
        if (enc_err(r, cbor_encode_tag(enc, t))) return -1;
        if (cbor_value_advance_fixed(it)) { r->parse_stop = 1; return -1; }
        if (depth > 200 || !cbor_value_is_valid(it)) { r->parse_stop = 1; return -1; }
        return transcode(it, enc, depth + 1, r);
    }
    case CborArrayType:
    case CborMapType: {
        size_t len = CborIndefiniteLength;
        int definite = 0;
        if (cbor_value_is_length_known(it)) {
            e = ty == CborArrayType ? cbor_value_get_array_length(it, &len) : cbor_value_get_map_length(it, &len);
            if (e) { r->parse_stop = 1; return -1; }
            if (g_opt & OPT_FORCE_INDEF) len = CborIndefiniteLength; else definite = 1;
        }
        if (depth > 200) { r->parse_stop = 1; return -1; }
        CborEncoder c;
        e = ty == CborArrayType ? cbor_encoder_create_array(enc, &c, len) : cbor_encoder_create_map(enc, &c, len);
        if (enc_err(r, e)) return -1;
        CborValue in;
        if (cbor_value_enter_container(it, &in)) { r->parse_stop = 1; return -1; }
        while (!cbor_value_at_end(&in))
            if (transcode(&in, &c, depth + 1, r)) return -1;
        if (cbor_value_leave_container(it, &in)) { r->parse_stop = 1; return -1; }
        e = (g_opt & OPT_CHECKED) ? cbor_encoder_close_container_checked(enc, &c) : cbor_encoder_close_container(enc, &c);
        if (e == CborErrorTooManyItems || e == CborErrorTooFewItems) {
            (void)definite;
            FAIL("close_container item count error although the declared count was honoured");
        }
        if (enc_err(r, e)) return -1;
        return 0;
    }
    case CborTextStringType:
    case CborByteStringType: {
        uint8_t *d = NULL; size_t dl = 0;
        e = ty == CborTextStringType ? cbor_value_dup_text_string(it, (char **)&d, &dl, it)
                                     : cbor_value_dup_byte_string(it, &d, &dl, it);
        if (e) { r->parse_stop = 1; return -1; }
        uint8_t *exact = malloc(dl + 1);        /* tight source: dl bytes + NUL for stringz */
        memcpy(exact, d, dl + 1);
        free(d);
        if (ty == CborByteStringType)
            e = cbor_encode_byte_string(enc, exact, dl);
        else if ((g_opt & OPT_STRINGZ) && !memchr(exact, 0, dl))
            e = cbor_encode_text_stringz(enc, (const char *)exact);
        else
            e = cbor_encode_text_string(enc, (const char *)exact, dl);
        free(exact);
        return enc_err(r, e);
    }
    case CborIntegerType: {
        uint64_t raw = 0;
        cbor_value_get_raw_integer(it, &raw);
        if (cbor_value_is_unsigned_integer(it)) {
            if ((g_opt & OPT_USE_INT) && raw <= (uint64_t)INT64_MAX) e = cbor_encode_int(enc, (int64_t)raw);
            else e = cbor_encode_uint(enc, raw);
        } else {
            if ((g_opt & OPT_USE_INT) && raw <= (uint64_t)INT64_MAX) e = cbor_encode_int(enc, -(int64_t)raw - 1);
            else e = cbor_encode_negative_int(enc, raw + 1);    /* 0 encodes -2^64 (documented) */
        }
        break;
    }
    case CborSimpleType: {
        uint8_t s = 0;
        cbor_value_get_simple_type(it, &s);
        e = cbor_encode_simple_value(enc, s);
        if (e == CborErrorIllegalSimpleType) FAIL("decoder produced a simple value the encoder rejects");
        break;
    }
    case CborBooleanType: { bool b = false; cbor_value_get_boolean(it, &b); e = cbor_encode_boolean(enc, b); break; }
    case CborNullType: e = cbor_encode_null(enc); break;
    case CborUndefinedType: e = cbor_encode_undefined(enc); break;
    case CborHalfFloatType: {
        uint16_t h = 0; float f = 0;
        cbor_value_get_half_float(it, &h);
        if (g_opt & OPT_HALF_AS_FLOAT) {
            if (cbor_value_get_half_float_as_float(it, &f)) FAIL("half_float_as_float");
            e = cbor_encode_float_as_half_float(enc, f);
        } else {
            e = cbor_encode_half_float(enc, &h);
        }
        break;
    }
    case CborFloatType: { float f = 0; cbor_value_get_float(it, &f); e = cbor_encode_float(enc, f); break; }
    case CborDoubleType: { double d = 0; cbor_value_get_double(it, &d); e = cbor_encode_double(enc, d); break; }
    default:
        r->parse_stop = 1;
        return -1;
    }
    if (enc_err(r, e)) return -1;
    if (cbor_value_advance_fixed(it)) { r->parse_stop = 1; return -1; }
    return 0;
}

static void transcode_seq(const uint8_t *in, size_t len, CborEncoder *enc, struct run *r)
{
    const uint8_t *p = in, *end = in + len;
    memset(r, 0, sizeof(*r));
    for (int item = 0; item < 16 && p < end; item++) {
        CborParser parser; CborValue it;
        if (cbor_parser_init(p, (size_t)(end - p), 0, &parser, &it)) { r->parse_stop = 1; return; }
        if (transcode(&it, enc, 0, r)) return;
        p = cbor_value_get_next_byte(&it);
    }
    if (p != end) r->parse_stop = 1;        /* more than 16 items: do not compare */
}

/* ====================== OPS ====================== */
struct rd { const uint8_t *p, *end; };
static unsigned rd8(struct rd *s) { return s->p < s->end ? *s->p++ : 0; }
static uint64_t rdn(struct rd *s, unsigned sel)
{
    unsigned nbytes = 1u << (sel & 3);
    uint64_t v = 0;
    for (unsigned i = 0; i < nbytes; i++) v = v << 8 | rd8(s);
    return v;
}
static size_t rdlen(struct rd *s)
{
    unsigned b = rd8(s);
    static const size_t special[] = { 256, 65535, 65536, 0xffffffffu, 0x100000000ull, SIZE_MAX / 2,
                                      SIZE_MAX / 2 + 1, SIZE_MAX - 1, 23, 24, 25 };
    if (b == 255) return CborIndefiniteLength;
    if (b >= 200) return special[(b - 200) % (sizeof(special) / sizeof(special[0]))];
    return b;
}

#define MAXDEPTH 24
static void run_ops(const uint8_t *ops, size_t n, CborEncoder *root, struct run *r)
{
    CborEncoder st[MAXDEPTH + 1];
    size_t cnt[MAXDEPTH + 1];
    int ismap_indef[MAXDEPTH + 1];
    int sp = 0, tag_pending = 0;
    struct rd s = { ops, ops + n };
    memset(r, 0, sizeof(*r));
    st[0] = *root;
    cnt[0] = 0; ismap_indef[0] = 0;

    while (s.p < s.end) {
        unsigned op = *s.p++;
        CborEncoder *enc = &st[sp];
        CborError e = CborNoError;
        int is_value = 1;
        switch (op & 15) {
        case 0: e = cbor_encode_uint(enc, rdn(&s, op >> 4)); break;
        case 1: e = cbor_encode_int(enc, (int64_t)rdn(&s, op >> 4)); break;
        case 2: e = cbor_encode_negative_int(enc, rdn(&s, op >> 4)); break;
        case 3: {
            uint8_t sv = (uint8_t)rd8(&s);
            /* simple value 24: skip the well-formedness oracle for this run */
            if (sv == 24) r->shaky = 1;
            e = cbor_encode_simple_value(enc, sv);
            break;
        }
        case 4: e = cbor_encode_tag(enc, rdn(&s, op >> 4)); is_value = 0; break;
        case 5: case 6: case 7: {
            size_t L = rd8(&s);
            if (op & 0x80) L *= 9;
            char *src = malloc(L + ((op & 15) == 7));           /* exact-size source */
            for (size_t i = 0; i < L; i++) src[i] = (char)('a' + (i + op) % 26);
            if ((op & 15) == 5) e = cbor_encode_text_string(enc, src, L);
            else if ((op & 15) == 6) e = cbor_encode_byte_string(enc, (const uint8_t *)src, L);
            else { src[L] = 0; e = cbor_encode_text_stringz(enc, src); }
            free(src);
            break;
        }
        case 8: { uint32_t b = (uint32_t)rdn(&s, 2); float f; memcpy(&f, &b, 4); e = cbor_encode_float(enc, f); break; }
        case 9: { uint64_t b = rdn(&s, 3); double d; memcpy(&d, &b, 8); e = cbor_encode_double(enc, d); break; }
        case 10: { uint16_t h = (uint16_t)rdn(&s, 1); e = cbor_encode_half_float(enc, &h); break; }
        case 11: {
            int8_t b = (int8_t)rd8(&s);
            float f = b == 127 ? INFINITY : b == -128 ? -INFINITY : b == 126 ? NAN : (float)b / 8.0f;
            e = cbor_encode_float_as_half_float(enc, f);         /* always inside the half-float range */
            break;
        }
        case 12: case 13: {
            if (sp == MAXDEPTH) continue;
            size_t L = rdlen(&s);
            e = (op & 15) == 12 ? cbor_encoder_create_array(enc, &st[sp + 1], L)
                                : cbor_encoder_create_map(enc, &st[sp + 1], L);
            if (e == CborNoError || e == CborErrorOutOfMemory) {
                cnt[sp]++; tag_pending = 0;
                sp++;
                cnt[sp] = 0;
                ismap_indef[sp] = (op & 15) == 13 && L == CborIndefiniteLength;
            }
            is_value = -1;
            break;
        }
        case 14: {
            if (sp == 0) continue;
            if (tag_pending || (ismap_indef[sp] && (cnt[sp] & 1))) r->shaky = 1;
            tag_pending = 0;
            e = (op & 0x10) ? cbor_encoder_close_container_checked(&st[sp - 1], &st[sp])
                            : cbor_encoder_close_container(&st[sp - 1], &st[sp]);
            sp--;
            is_value = -1;
            break;
        }
        case 15: {
            size_t L = rd8(&s) & 31;
            uint8_t *src = malloc(L);
            for (size_t i = 0; i < L; i++) src[i] = (uint8_t)rd8(&s);
            e = cbor_encode_raw(enc, src, L);
            free(src);
            r->raw = 1;
            is_value = -1;
            break;
        }
        }
        if (is_value == 1) { cnt[sp]++; tag_pending = 0; }
        else if (is_value == 0) tag_pending = 1;
        if (enc_err(r, e)) { *root = st[0]; return; }
    }
    while (sp > 0) {
        if (tag_pending || (ismap_indef[sp] && (cnt[sp] & 1))) r->shaky = 1;
        tag_pending = 0;
        CborError e = cbor_encoder_close_container(&st[sp - 1], &st[sp]);
        sp--;
        if (enc_err(r, e)) { *root = st[0]; return; }
    }
    if (tag_pending) r->shaky = 1;
    *root = st[0];
}

/* ====================== driver ====================== */
static int g_mode_ops;
static const uint8_t *g_payload;
static size_t g_paylen;

static void encode_into(uint8_t *buf, size_t size, CborEncoder *enc, struct run *r)
{
    cbor_encoder_init(enc, buf, size, 0);
    if (g_mode_ops) run_ops(g_payload, g_paylen, enc, r);
    else transcode_seq(g_payload, g_paylen, enc, r);
}

int main(void)
{
    static uint8_t in[1 << 16];
    size_t n = fread(in, 1, sizeof(in), stdin);
    if (n < 5) return 0;
    g_mode_ops = in[0] & 1;
    g_opt = in[0];
    size_t S = in[1] | (size_t)(in[2] & 3) << 8;
    g_paylen = n - 4;
    uint8_t *payload = malloc(g_paylen);
    memcpy(payload, in + 4, g_paylen);
    g_payload = payload;

    uint8_t *buf1 = malloc(S);                    /* exact size, also for S == 0 */
    memset(buf1, 0xA5, S);
    CborEncoder enc;
    struct run r1;
    encode_into(buf1, S, &enc, &r1);

    uint8_t *final = NULL;
    size_t final_len = 0;
    int have_final = 0;

    if (!r1.fatal && !r1.parse_stop) {
        size_t extra = cbor_encoder_get_extra_bytes_needed(&enc);
        if (r1.oom) {
            if (extra == 0) FAIL("OutOfMemory reported but extra_bytes_needed == 0");
            if (extra > (1u << 26)) FAIL("implausible extra_bytes_needed");
            final_len = S + extra;
            final = malloc(final_len);
            CborEncoder enc2; struct run r2;
            encode_into(final, final_len, &enc2, &r2);
            if (r2.fatal || r2.parse_stop) FAIL("second pass failed differently");
            if (r2.oom) FAIL("buffer grown by extra_bytes_needed is still too small");
            if (cbor_encoder_get_extra_bytes_needed(&enc2) != 0) FAIL("extra != 0 after success");
            if (cbor_encoder_get_buffer_size(&enc2, final) != final_len) FAIL("extra_bytes_needed over-estimates");
            have_final = 1;
        } else {
            if (extra != 0) FAIL("extra_bytes_needed != 0 without OutOfMemory");
            final_len = cbor_encoder_get_buffer_size(&enc, buf1);
            if (final_len > S) FAIL("buffer_size larger than the buffer");
            final = malloc(final_len);
            CborEncoder enc2; struct run r2;
            encode_into(final, final_len, &enc2, &r2);
            if (r2.fatal || r2.parse_stop || r2.oom) FAIL("exact-size re-encode failed");
            if (cbor_encoder_get_buffer_size(&enc2, final) != final_len || memcmp(final, buf1, final_len))
                FAIL("exact-size re-encode differs");
            have_final = 1;
            if (final_len > 0) {
                size_t small = in[3] % final_len;         /* 0 .. final_len-1 */
                uint8_t *b3 = malloc(small);
                CborEncoder enc3; struct run r3;
                encode_into(b3, small, &enc3, &r3);
                if (r3.fatal || r3.parse_stop) FAIL("short re-encode failed differently");
                if (!r3.oom) FAIL("short buffer did not report OutOfMemory");
                if (cbor_encoder_get_extra_bytes_needed(&enc3) != final_len - small) FAIL("extra_bytes_needed wrong");
                free(b3);
            }
        }
    }

    if (have_final) {
        /* writer-callback encoder must produce the same bytes */
        struct vec v = { NULL, 0, 0 };
        CborEncoder wenc; struct run rw;
        cbor_encoder_init_writer(&wenc, vec_writer, &v);
        if (g_mode_ops) run_ops(g_payload, g_paylen, &wenc, &rw);
        else transcode_seq(g_payload, g_paylen, &wenc, &rw);
        if (rw.fatal || rw.oom || rw.parse_stop) FAIL("writer encoder failed");
        if (v.len != final_len || (final_len && memcmp(v.p, final, final_len))) FAIL("writer output differs");
        free(v.p);

        if (!g_mode_ops) {
            struct sink a = { NULL, 0, 0 }, b = { NULL, 0, 0 };
            int ia = 0, ib = 0;
            int ra = pretty_seq(g_payload, g_paylen, &a, 16, UINT32_MAX, &ia);
            int rb = pretty_seq(final, final_len, &b, 1 << 20, CborValidateShortestIntegrals, &ib);
            if (rb == -2) FAIL("re-encoded stream fails validation");
            if (ra == 0) {
                if (rb != 0) FAIL("re-encoded stream does not parse");
                if (ia != ib || a.len != b.len || memcmp(a.buf, b.buf, a.len)) {
                    fprintf(stderr, "orig: %s\nre  : %s\n", a.buf, b.buf);
                    FAIL("round trip differs");
                }
            }
            free(a.buf); free(b.buf);
        } else if (!r1.raw && !r1.shaky) {
            struct sink b = { NULL, 0, 0 };
            int ib = 0;
            int rb = pretty_seq(final, final_len, &b, 1 << 20, CborValidateShortestIntegrals, &ib);
            if (rb != 0 && rb != -1) FAIL("encoder output is not well-formed CBOR");
            if (rb == -1) {
                /* -1 can only be a pretty-printer refusal; the plain parser must still accept everything */
                const uint8_t *p = final, *end = final + final_len;
                while (p < end) {
                    CborParser parser; CborValue it;
                    if (cbor_parser_init(p, (size_t)(end - p), 0, &parser, &it)) FAIL("encoder output: parser_init");
                    if (cbor_value_advance(&it)) FAIL("encoder output: advance");
                    p = cbor_value_get_next_byte(&it);
                }
            }
            free(b.buf);
        }
    }
    free(final);
    free(buf1);
    free(payload);
    return 0;
}
