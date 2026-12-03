#!/usr/bin/env python3
# base quirc seeds made with python-qrcode
# usage: base_seeds.py <quirc source dir (unused)> <out dir> decode|image
#   decode: byte 0 = qr version - 1, then the cell bitmap (fuzz_quirc_decode.c)
#   image:  2 bytes width/height - 16, then 8-bit pixels (fuzz_quirc_image.c)
import os
import sys

import qrcode

C = qrcode.constants
CODES = [
    (1, C.ERROR_CORRECT_L, b"HELLO"),
    (2, C.ERROR_CORRECT_M, b"12345678901234"),
    (3, C.ERROR_CORRECT_Q, b"http://example.com/abc"),
    (5, C.ERROR_CORRECT_H, b"binary\x00\xff\x80data"),
    (7, C.ERROR_CORRECT_L, "テスト".encode("shift_jis")),
    (10, C.ERROR_CORRECT_M, b"A" * 100),
]
# 4 px modules and a 4-module quiet zone, at most 255 px a side
PX = 4
QZ = 4


def matrix(ver, ecc, payload):
    q = qrcode.QRCode(version=ver, error_correction=ecc, border=0)
    q.add_data(payload)
    q.make(fit=False)
    return q.get_matrix()


def cell_bitmap(m):
    size = len(m)
    bits = bytearray((size * size + 7) // 8)
    for y in range(size):
        for x in range(size):
            if m[y][x]:
                k = y * size + x
                bits[k >> 3] |= 1 << (k & 7)
    return bytes([(size - 17) // 4 - 1]) + bytes(bits)


def image(m):
    size = len(m)
    side = (size + 2 * QZ) * PX
    if side > 255:
        return None
    img = bytearray(b"\xff" * (side * side))
    for y in range(size):
        for x in range(size):
            if m[y][x]:
                for dy in range(PX):
                    o = ((y + QZ) * PX + dy) * side + (x + QZ) * PX
                    img[o:o + PX] = b"\x00" * PX
    return bytes([(side - 16) % 240, (side - 16) % 240]) + bytes(img)


def main():
    out, kind = sys.argv[2], sys.argv[3]
    os.makedirs(out, exist_ok=True)
    n = 0
    for i, (ver, ecc, payload) in enumerate(CODES):
        m = matrix(ver, ecc, payload)
        if kind == "decode":
            data = cell_bitmap(m)
        elif len(m) <= 37:
            data = image(m)
        else:
            data = None
        if data is None:
            continue
        with open(os.path.join(out, f"s{i:02d}"), "wb") as f:
            f.write(data)
        n += 1
    print(n, "seeds")


if __name__ == "__main__":
    main()
