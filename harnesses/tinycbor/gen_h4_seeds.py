#!/usr/bin/env python3
"""Seeds for h4_enc_big.c: ctl[0] = output buffer size, then 5-byte records op, lencode, c2, c1, c0.
usage: gen_h4_seeds.py <out dir>"""
import os, sys
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
progs = {
    'bytes': [(0, 4, 0, 0, 0)], 'text': [(1, 4, 0, 0, 1)], 'mixed': [(0, 8, 0, 0, 2), (1, 2, 0, 0, 0)],
    'many': [(0, 1, 0, 0, 255), (1, 1, 0, 1, 0)], 'ops': [(2, 3, 0, 0, 0), (3, 3, 0, 0, 3)],
}
n = 0
for name, recs in progs.items():
    for size in (0, 1, 9, 64, 255):
        body = b''.join(bytes(r) for r in recs)
        open(os.path.join(out, '%s_%d' % (name, size)), 'wb').write(bytes([size]) + body)
        n += 1
print(n, 'seeds')
