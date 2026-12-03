/* tinycbor harness 4: encoder out-of-memory accounting with LARGE accounted sizes.
 *
 * h3 keeps every item small, so the "bytes still needed" counter never gets big.  Here the source
 * of every string is one large, readable, lazily-mapped (never touched) object, and an operation can
 * be repeated, so the counter that cbor_encoder_get_extra_bytes_needed() reports can grow very large
 * while the real output buffer stays tiny (0..255 bytes, exact-size heap block).
 *
 * Every call is a correct documented call: valid pointer + a length that lies inside the object;
 * encoding continues past CborErrorOutOfMemory (explicitly allowed: "CborEncoder functions will not
 * overrun the buffer, but will instead count how many more bytes are needed"); any other error stops.
 *
 * Input: ctl[0] = output buffer size, then 5-byte records  op, lencode, c2, c1, c0
 *   op & 3 == 0  cbor_encode_byte_string(region, len)   repeated (c2c1c0 + 1) times
 *   op & 3 == 1  cbor_encode_text_string(region, len)   repeated (c2c1c0 + 1) times   (all-NUL text)
 *   op & 3 == 2  cbor_encode_uint(c2c1c0)
 *   op & 3 == 3  open an indefinite array (op & 4) or close the innermost one
 *   len = lencode < 64 ? min(object size, 2^lencode) : lencode
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "cbor.h"

#define MAXDEPTH 8
#define MAXCALLS (1ul << 21)

int main(void)
{
    static uint8_t in[4096];
    size_t n = fread(in, 1, sizeof(in), stdin);
    if (n < 6) return 0;

    size_t objsz = 0;
    uint8_t *obj = MAP_FAILED;
    for (int sh = 45; sh >= 30 && obj == MAP_FAILED; sh--) {
        objsz = (size_t)1 << sh;
        obj = mmap(NULL, objsz, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    }
    if (obj == MAP_FAILED) return 0;

    size_t S = in[0];
    uint8_t *out = malloc(S);
    CborEncoder st[MAXDEPTH + 1];
    int sp = 0, oom = 0;
    unsigned long calls = 0;
    cbor_encoder_init(&st[0], out, S, 0);

    for (size_t i = 1; i + 5 <= n; i += 5) {
        unsigned op = in[i], lc = in[i + 1];
        unsigned long cnt = (unsigned long)in[i + 2] << 16 | in[i + 3] << 8 | in[i + 4];
        size_t len = lc < 64 ? ((size_t)1 << lc) : lc;
        if (len > objsz) len = objsz;
        CborError e = CborNoError;
        switch (op & 3) {
        case 0:
        case 1:
            for (unsigned long k = 0; k <= cnt && calls < MAXCALLS; k++, calls++) {
                e = (op & 3) ? cbor_encode_text_string(&st[sp], (const char *)obj, len)
                             : cbor_encode_byte_string(&st[sp], obj, len);
                if (e == CborErrorOutOfMemory) oom = 1;
                else if (e) goto done;
            }
            e = CborNoError;
            break;
        case 2:
            e = cbor_encode_uint(&st[sp], cnt);
            break;
        case 3:
            if (op & 4) {
                if (sp == MAXDEPTH) continue;
                e = cbor_encoder_create_array(&st[sp], &st[sp + 1], CborIndefiniteLength);
                if (e == CborNoError || e == CborErrorOutOfMemory) sp++;
            } else {
                if (sp == 0) continue;
                e = cbor_encoder_close_container(&st[sp - 1], &st[sp]);
                sp--;
            }
            break;
        }
        if (e == CborErrorOutOfMemory) oom = 1;
        else if (e) goto done;
    }
    while (sp > 0) {
        CborError e = cbor_encoder_close_container(&st[sp - 1], &st[sp]);
        sp--;
        if (e == CborErrorOutOfMemory) oom = 1;
        else if (e) goto done;
    }
    {
        size_t extra = cbor_encoder_get_extra_bytes_needed(&st[0]);
        if (oom && extra == 0) { fprintf(stderr, "ORACLE-FAIL OutOfMemory but extra_bytes_needed == 0\n"); abort(); }
        if (!oom && cbor_encoder_get_buffer_size(&st[0], out) > S) { fprintf(stderr, "ORACLE-FAIL buffer_size > S\n"); abort(); }
    }
done:
    free(out);
    munmap(obj, objsz);
    return 0;
}
