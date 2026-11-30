#!/usr/bin/env python3
"""Base tinycbor seeds: 4 little-endian flag bytes, then a CBOR stream.
usage: base_seeds.py <tinycbor source dir (unused)> <out dir>"""
import os, struct, sys
out = sys.argv[2]
os.makedirs(out, exist_ok=True)
cb = [bytes.fromhex(x) for x in [
    'a26161016162820203', '9f0102ff', 'bf6161f5ff', '5f42010243030405ff', '7f616161626163ff',
    'c1fb41d452d9ec200000', 'd8184401020304', 'f97e00', 'fa7f800000', 'fb7ff0000000000000', 'f6f7f4f5e0f8ff',
    '1bffffffffffffffff3bffffffffffffffff', '8301820203820405', 'a201020304',
    'c074323031332d30332d32315432303a30343a30305a',
    'd9d9f7a1616182f93c00fb3ff199999999999a', '98190102030405060708090a0b0c0d0e0f101112131415161718181819']]
i = 0
for d in cb:
    for fl in (0, 0xffffffff, 0x80000000):
        open(os.path.join(out, 's%03d' % i), 'wb').write(struct.pack('<I', fl) + d)
        i += 1
print(i, 'seeds')
