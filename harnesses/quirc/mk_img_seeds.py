#!/usr/bin/env python3
# seeds for fuzz_bigsparse (dir a) and fuzz_lifecycle (dir b): drawing-program byte streams
# usage: mk_img_seeds.py <bigsparse dir> <lifecycle dir>
import math
import os
import random
import struct
import sys

REUSE = bytes([6])
AGAIN = bytes([7])

rnd = random.Random(5)


def u16(v):
    return struct.pack("<H", v & 0xffff)


def s16(v):
    return struct.pack("<h", int(max(-32768, min(32767, round(v)))))


def bytemode(ver, payload):
    # one byte-mode segment, terminator, padded to a whole byte
    bits = "0100" + format(len(payload), "08b" if ver < 10 else "016b")
    bits += "".join(format(c, "08b") for c in payload) + "0000"
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def qr(ver, x, y, m=4, lvl=1, mask=0, rot=0, mirror=0, noqz=0, inv=0, payload=b"hello quirc", affine=None):
    d = bytemode(ver, payload)[:255]
    f = lvl | mask << 2 | noqz << 5 | rot << 6
    if affine:
        ax, ay, bx, by = affine
        return (bytes([2 | inv << 4 | 0x20, ver - 1, f]) + u16(x + 32) + u16(y + 32)
                + s16(ax * 16) + s16(ay * 16) + s16(bx * 16) + s16(by * 16) + bytes([len(d)]) + d)
    return bytes([2 | inv << 4 | mirror << 6, ver - 1, f]) + u16(x + 32) + u16(y + 32) + bytes([m - 1, len(d)]) + d


def finder(x, y, m, my=None, inv=0):
    big = 0x20 if m > 12 else 0
    if my is None:
        return bytes([1 | inv << 4 | big]) + u16(x + 8) + u16(y + 8) + bytes([m - 1])
    return bytes([1 | inv << 4 | big | 0x40]) + u16(x + 8) + u16(y + 8) + bytes([m - 1, my - 1])


def triple(x, y, m, size, big=0):
    return bytes([3 | big << 5]) + u16(x) + u16(y) + bytes([m - 1, size - 14])


def rect(x, y, w, h, col):
    return bytes([0x20]) + u16(x) + u16(y) + u16(w) + u16(h) + bytes([col])


def align(x, y, m):
    return bytes([4]) + u16(x) + u16(y) + bytes([m - 1])


def noise(x, y, w, h, seed, dens):
    return bytes([5 | 0x20]) + u16(x) + u16(y) + u16(w) + u16(h) + bytes([seed, dens])


def serp(x, y, w, h, p, vert):
    return bytes([6 | 0x20 | vert << 6]) + u16(x) + u16(y) + u16(w) + u16(h) + bytes([p - 2])


def rings(x, y, t, k):
    return bytes([7]) + u16(x) + u16(y) + bytes([t - 1, k - 1])


def copy(sx, sy, dx, dy, w, h):
    return bytes([8 | 0x20]) + u16(sx) + u16(sy) + u16(dx) + u16(dy) + u16(w) + u16(h)


def grad(base, step):
    return bytes([9, base, step])


def raw(off, data):
    return bytes([15]) + u16(off & 0xffff) + bytes([off >> 16, len(data) - 1]) + data


def rotaff(deg, m, shear=0.0):
    t = math.radians(deg)
    return (m * math.cos(t), m * math.sin(t), -m * math.sin(t) + shear * m, m * math.cos(t))


def resize_cls(cls, a, b):
    return bytes([cls << 3]) + u16(a) + u16(b)


def resize(w, h):
    return resize_cls(6, w - 1, h - 1)


def frame(prog, nops=1, kind=2, dbl=0, black=0):
    return bytes([kind | (dbl | black << 1 | (nops - 1) << 2) << 3]) + prog


def rawframe(data):
    return bytes([5]) + u16(len(data) - 1) + data


def bigsparse_seeds():
    # (tag, width, height, program, background)
    s = [
        ("v1_m6", 300, 300, qr(1, 40, 40, 6), 255),
        ("v2_m5_Q", 320, 240, qr(2, 60, 50, 5, lvl=3, mask=3), 255),
        ("v7_m3", 400, 400, qr(7, 30, 30, 3, lvl=2, mask=5), 255),
        ("v14_m3", 400, 400, qr(14, 20, 20, 3, lvl=0, mask=1, payload=bytes(range(64, 120))), 255),
        ("v40_m5", 1024, 1024, qr(40, 30, 30, 5, payload=bytes(range(32, 122)) * 2), 255),
        ("v25_m2", 512, 512, qr(25, 30, 30, 2, lvl=3), 255),
        ("wide_right", 4096, 256, qr(3, 3900, 40, 4, mask=2), 255),
        ("tall_bottom", 256, 4096, qr(3, 40, 3900, 4, mask=6), 255),
        ("wide_two", 4096, 200, qr(1, 10, 20, 5) + qr(2, 3900, 20, 5, lvl=2), 255),
        ("rot90", 400, 400, qr(4, 50, 50, 5, rot=1), 255),
        ("rot180", 400, 400, qr(4, 50, 50, 5, rot=2), 255),
        ("rot270", 400, 400, qr(4, 50, 50, 5, rot=3), 255),
        ("mirror", 400, 400, qr(3, 50, 50, 6, mirror=1), 255),
        ("inverted", 400, 400, qr(3, 50, 50, 6, inv=1), 0),
    ]
    for deg in (10, 30, 45, 60):
        s.append((f"aff{deg}", 700, 700, qr(2, 300, 150, affine=rotaff(deg, 7)), 255))
    s += [
        ("shear", 900, 500, qr(5, 150, 60, affine=rotaff(5, 6, 0.4)), 255),
        ("aff_big", 2048, 512, qr(1, 1500, 40, affine=rotaff(20, 14)), 255),
        ("aff_tiny", 600, 300, qr(6, 100, 50, affine=(1.5, 0.2, -0.2, 1.5)), 255),
        ("aff_aniso", 2000, 500, qr(2, 100, 50, affine=(60, 0, 0, 8)), 255),
        ("finders_far", 4096, 256, finder(4, 4, 2) + finder(4070, 4, 2) + finder(4, 230, 2), 255),
        ("finders_L_big", 2048, 512, finder(50, 50, 30) + finder(1500, 50, 30) + finder(50, 280, 30), 255),
        ("finders_many", 800, 800, b"".join(finder(20 + 90 * (i % 8), 20 + 90 * (i // 8), 1 + i % 9)
                                            for i in range(10)), 255),
        ("finders_aniso", 1000, 400, finder(20, 20, 4, 9) + finder(500, 20, 4, 9) + finder(20, 250, 4, 9), 255),
        ("triple_25", 400, 400, triple(40, 40, 6, 25), 255),
        ("triple_57", 600, 600, triple(20, 20, 6, 57), 255),
        ("triple_177", 1024, 1024, triple(20, 20, 5, 177), 255),
        ("triple_209", 1024, 1024, triple(8, 8, 4, 209), 255),
        ("triple_13", 300, 300, triple(40, 40, 6, 14), 255),
        ("triple_wide", 4096, 250, triple(10, 10, 1, 200, big=1) + triple(2000, 10, 19, 21, big=1), 255),
        ("serp_v", 600, 600, serp(10, 10, 580, 580, 3, 1) + finder(250, 250, 5), 255),
        ("serp_h", 600, 600, serp(10, 10, 580, 580, 2, 0) + qr(1, 400, 400, 4), 255),
        ("rings", 800, 300, rings(150, 150, 8, 8) + rings(500, 150, 3, 5) + rings(700, 100, 1, 3), 255),
        ("noise_qr", 500, 500, noise(0, 0, 500, 500, 7, 40) + qr(2, 100, 100, 6) + grad(10, 3), 255),
        ("copies", 1200, 300, qr(1, 10, 10, 4) + copy(0, 0, 150, 0, 140, 140) + copy(0, 0, 300, 0, 300, 140)
         + copy(0, 0, 600, 0, 600, 140) + copy(0, 0, 0, 150, 1200, 140), 255),
        ("raw", 64, 64, raw(100, bytes(rnd.randrange(256) for _ in range(200))) + finder(10, 10, 2), 255),
        ("small", 17, 9, finder(0, 0, 1), 255),
        ("1xN", 1, 4096, rect(0, 10, 1, 500, 0), 255),
        ("Nx1", 4096, 1, rect(100, 0, 300, 1, 0) + rect(500, 0, 50, 1, 0), 255),
        ("qr_plus_align", 700, 700, qr(10, 40, 40, 4, lvl=3) + align(600, 600, 4) + rect(0, 650, 700, 5, 0), 255),
        ("clipped", 300, 300, qr(5, 150, 150, 6) + qr(1, -20, -20, 6), 255),
        ("huge_module", 4096, 256, finder(20, 20, 30) + finder(2000, 20, 30) + finder(3800, 20, 30), 255),
    ]
    return s


def lifecycle_seeds():
    # (tag, sequence of resizes and frames)
    many_finders = b"".join(finder(10 + 70 * (i % 9), 10 + 70 * (i // 9), 2 + i % 5) for i in range(8))
    many_triples = b"".join(triple(10 + 150 * i, 10, 2, 21 + 4 * i) for i in range(4))
    return [
        ("one", resize(300, 300) + frame(qr(1, 40, 40, 6))),
        ("grow", resize(120, 120) + frame(qr(1, 10, 10, 4)) + resize(400, 400) + frame(qr(3, 40, 40, 6)) + AGAIN),
        ("shrink", resize(500, 500) + frame(qr(6, 40, 40, 6)) + resize(90, 90) + frame(qr(1, 2, 2, 3))
         + resize(20, 20) + frame(finder(2, 2, 1))),
        ("shrink_reuse", resize(400, 400) + frame(qr(4, 40, 40, 6)) + resize(200, 200) + REUSE
         + resize(400, 400) + REUSE + AGAIN),
        ("same_obj_frames", resize(320, 240) + frame(qr(2, 30, 30, 5)) + frame(qr(2, 60, 30, 5, mirror=1))
         + frame(finder(10, 10, 3) + finder(200, 10, 3) + finder(10, 150, 3), nops=3) + REUSE + AGAIN + AGAIN),
        ("tiny", resize_cls(0, 5, 7) + frame(finder(0, 0, 1)) + resize_cls(0, 0, 9) + frame(b"\x00" * 8)
         + resize_cls(0, 15, 15) + rawframe(bytes(range(100)))),
        ("one_by_n", resize_cls(1, 0, 3000) + frame(rect(0, 5, 1, 900, 0)) + resize_cls(2, 3000, 0)
         + frame(rect(5, 0, 900, 1, 0)) + rawframe(bytes([0, 0, 255, 0, 255, 255, 0, 0, 0, 255, 0] * 9))),
        ("wide", resize_cls(3, 4095, 63) + frame(qr(1, 3900, 5, 2) + finder(5, 5, 2), nops=2)
         + resize_cls(4, 63, 4095) + frame(qr(1, 5, 3900, 2)) + AGAIN),
        ("fail_then_use", resize(200, 200) + frame(qr(2, 20, 20, 5)) + resize_cls(5, 1, 2) + AGAIN
         + resize_cls(5, 2, 1) + frame(qr(2, 20, 20, 5), dbl=1) + resize_cls(5, 7, 7) + REUSE),
        ("raw_frames", resize(64, 48) + rawframe(bytes(rnd.randrange(256) for _ in range(700))) + resize(33, 77)
         + rawframe(bytes(rnd.randrange(2) * 255 for _ in range(500))) + REUSE),
        ("grow_many", b"".join(resize(40 * k, 30 * k) + frame(qr(1, 5, 5, 1 + k // 2)) for k in range(1, 9))),
        ("shrink_many", b"".join(resize(40 * k, 30 * k) + frame(qr(1, 5, 5, 1 + k // 4)
                                                                 + serp(0, 0, 600, 600, 2, 1), nops=2)
                                 for k in range(9, 0, -1))),
        ("black_bg", resize(300, 300) + frame(qr(2, 40, 40, 6, inv=1), black=1) + resize(301, 299)
         + frame(qr(2, 40, 40, 6, inv=1), black=1)),
        ("many_caps", resize(640, 400) + frame(many_finders, nops=8) + frame(many_triples, nops=4) + AGAIN),
        ("serp_resize", resize(600, 400) + frame(serp(0, 0, 600, 400, 2, 1)) + resize_cls(4, 63, 3999)
         + frame(serp(0, 0, 64, 4000, 2, 1) + finder(20, 2000, 3), nops=2) + resize_cls(3, 3999, 63)
         + frame(serp(0, 0, 4000, 64, 2, 0))),
        ("affine", resize(640, 640) + frame(qr(2, 300, 150, affine=rotaff(30, 7))) + resize(500, 640)
         + frame(qr(2, 250, 150, affine=rotaff(45, 6)))),
    ]


def main():
    a, b = sys.argv[1], sys.argv[2]
    os.makedirs(a, exist_ok=True)
    os.makedirs(b, exist_ok=True)
    seeds = bigsparse_seeds()
    for i, (tag, w, h, prog, bg) in enumerate(seeds):
        with open(os.path.join(a, f"a{i:02d}_{tag}"), "wb") as f:
            f.write(u16(w - 1) + u16(h - 1) + bytes([bg]) + prog)
    print(len(seeds), "bigsparse seeds")
    seeds = lifecycle_seeds()
    for i, (tag, seq) in enumerate(seeds):
        with open(os.path.join(b, f"b{i:02d}_{tag}"), "wb") as f:
            f.write(seq)
    print(len(seeds), "lifecycle seeds")


if __name__ == "__main__":
    main()
