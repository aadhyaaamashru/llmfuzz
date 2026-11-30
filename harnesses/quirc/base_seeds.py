#!/usr/bin/env python3
"""Base quirc seeds made with python-qrcode.
usage: base_seeds.py <quirc source dir (unused)> <out dir> decode|image
  decode: byte 0 = QR version - 1, then the cell bitmap (fuzz_quirc_decode.c)
  image:  2 bytes width/height - 16, then 8-bit pixels (fuzz_quirc_image.c)"""
import os, sys
import qrcode
out, kind = sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)
C = qrcode.constants
n = 0
for i, (ver, ecc, payload) in enumerate([(1, C.ERROR_CORRECT_L, b'HELLO'), (2, C.ERROR_CORRECT_M, b'12345678901234'),
                                         (3, C.ERROR_CORRECT_Q, b'http://example.com/abc'),
                                         (5, C.ERROR_CORRECT_H, b'binary\x00\xff\x80data'),
                                         (7, C.ERROR_CORRECT_L, 'テスト'.encode('shift_jis')),
                                         (10, C.ERROR_CORRECT_M, b'A' * 100)]):
    q = qrcode.QRCode(version=ver, error_correction=ecc, border=0)
    q.add_data(payload)
    q.make(fit=False)
    m = q.get_matrix()
    size = len(m)
    if kind == 'decode':
        bits = bytearray((size * size + 7) // 8)
        for y in range(size):
            for x in range(size):
                if m[y][x]:
                    k = y * size + x
                    bits[k >> 3] |= 1 << (k & 7)
        open(os.path.join(out, 's%02d' % i), 'wb').write(bytes([(size - 17) // 4 - 1]) + bytes(bits))
        n += 1
    elif size <= 37:                       # 4 px modules + 4-module quiet zone, at most 255 px
        px, qz = 4, 4
        side = (size + 2 * qz) * px
        if side > 255:
            continue
        img = bytearray(b'\xff' * (side * side))
        for y in range(size):
            for x in range(size):
                if m[y][x]:
                    for dy in range(px):
                        o = ((y + qz) * px + dy) * side + (x + qz) * px
                        img[o:o + px] = b'\x00' * px
        open(os.path.join(out, 's%02d' % i), 'wb').write(bytes([(side - 16) % 240, (side - 16) % 240]) + bytes(img))
        n += 1
print(n, 'seeds')
