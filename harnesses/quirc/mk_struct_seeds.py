#!/usr/bin/env python3
# seeds for fuzz_struct_decode: 8 header bytes [+ explicit errors] + data codewords
# usage: mk_struct_seeds.py <out dir>
import os
import random
import struct
import sys

VERSIONS = (1, 9, 10, 26, 27, 40)
# every level, multi-block layouts
LAYOUTS = ((1, 0), (1, 2), (2, 3), (5, 3), (5, 2), (7, 2), (13, 3), (21, 0), (22, 0), (33, 2), (40, 2), (40, 3),
           (40, 0), (6, 1))
BULK = (0x81, 0x83, 0x8f, 0xc1, 0xc4, 0xd0, 0xff, 0xbe)
FORMATS = ((1, 0), (0x4001, 0), (0x0421, 0), (0x1111, 0), (0x7fff, 0), (0x7fff, 0x0003), (0x5412, 0x5412),
           (0x00ff, 0x7000), (0x2a2a, 0x1500))

rnd = random.Random(99)


def b(v, n):
    return format(v, f"0{n}b")


def lenbits(mode, ver):
    t = 0 if ver < 10 else (1 if ver < 27 else 2)
    return {1: (10, 12, 14), 2: (9, 11, 13), 4: (8, 16, 16), 8: (8, 10, 12)}[mode][t]


def seg(mode, ver, count, body=""):
    return b(mode, 4) + b(count, lenbits(mode, ver)) + body


def full(mode, ver):
    # segment with the largest count its length field holds
    return seg(mode, ver, (1 << lenbits(mode, ver)) - 1, "1" * 64)


def rbits(n):
    return "".join(rnd.choice("01") for _ in range(n))


def pack(bits, pad="0"):
    while len(bits) % 8:
        bits += pad
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def seed(ver, lvl, bits, mask=0, tr=0, cyc=0, fmt=None, explicit=(), bulk=0, pad="0"):
    b1 = lvl | mask << 2 | tr << 5 | cyc << 6 | (0x80 if fmt else 0)
    b2 = (0xc0 | (len(explicit) - 1)) if explicit else 0
    f0, f1 = fmt or (0, 0)
    hdr = bytes([ver - 1, b1, b2, bulk]) + struct.pack("<HH", f0, f1)
    return hdr + b"".join(struct.pack("<HB", p, x) for p, x in explicit) + pack(bits, pad)


def segment_seeds(ver):
    # every segment mode, its longest count, eci, structured append and fnc1
    lvl = 1
    s = [
        ("num", seed(ver, lvl, seg(1, ver, 8, b(999, 10) + b(123, 10) + b(99, 7)) + seg(1, ver, 1, b(9, 4)))),
        ("num_max", seed(ver, lvl, full(1, ver), cyc=1, pad="1")),
        ("num_big", seed(ver, lvl, seg(1, ver, 3 * 40, b(999, 10) * 40), cyc=1)),
        ("alpha", seed(ver, lvl, seg(2, ver, 5, b(2024, 11) + b(2047, 11) + b(63, 6)))),
        ("alpha_max", seed(ver, lvl, full(2, ver), cyc=1, pad="1")),
        ("byte", seed(ver, lvl, seg(4, ver, 6, rbits(48)) + seg(4, ver, 0))),
        ("byte_max", seed(ver, lvl, full(4, ver), cyc=1, pad="1")),
        ("kanji", seed(ver, lvl, seg(8, ver, 4, b(0, 13) + b(0x1ebc, 13) + b(0x1ebd, 13) + b(0x1fff, 13)))),
        ("kanji_max", seed(ver, lvl, full(8, ver), cyc=1, pad="1")),
        ("eci1", seed(ver, lvl, "0111" + b(26, 8) + seg(4, ver, 3, b(0xe2, 8) + b(0x82, 8) + b(0xac, 8)))),
        ("eci2", seed(ver, lvl, "0111" + "10" + "1" * 14 + seg(2, ver, 2, b(2024, 11)))),
        ("eci3", seed(ver, lvl, "0111" + "110" + "1" * 21 + seg(1, ver, 3, b(999, 10)))),
        ("eci_trunc", seed(ver, lvl, seg(4, ver, 1, b(65, 8)) + "0111" + "110" + "1" * 5, pad="1")),
        ("sa", seed(ver, lvl, "0011" + b(0x21, 8) + b(0x5a, 8) + seg(4, ver, 2, b(0x48, 8) + b(0x49, 8)))),
        ("fnc1", seed(ver, lvl, "0101" + seg(2, ver, 2, b(1000, 11)) + "1001" + b(37, 8) + seg(1, ver, 3, b(7, 10)))),
        ("mixed", seed(ver, lvl, seg(1, ver, 3, b(42, 10)) + seg(2, ver, 2, b(100, 11)) + seg(4, ver, 2, rbits(16))
                       + seg(8, ver, 1, b(77, 13)) + "0111" + b(3, 8) + seg(4, ver, 1, b(0x41, 8)))),
    ]
    one = seg(1, ver, 0) + seg(2, ver, 0) + seg(4, ver, 0) + seg(8, ver, 0)
    s += [
        ("zero_chain", seed(ver, lvl, one * 4, cyc=1)),
        # repeated short numeric segments
        ("dense_cyc", seed(ver, lvl, seg(1, ver, 3, b(999, 10)), cyc=1)),
        ("kanji_cyc", seed(ver, lvl, seg(8, ver, 2, "1" * 26), cyc=1)),
    ]
    return s


def layout_seeds(ver, lvl):
    # several masks, transposed, bulk errors, explicit errors, format corruption
    body = seg(4, ver, 12, rbits(96)) + seg(1, ver, 4, b(512, 10) + b(7, 4))
    s = []
    for mask in (0, 3, 5, 7):
        s.append((f"lv{lvl}_m{mask}", seed(ver, lvl, body, mask=mask)))
    s.append((f"lv{lvl}_T", seed(ver, lvl, body, mask=2, tr=1)))
    for bulk in BULK:
        s.append((f"lv{lvl}_bulk{bulk:02x}", seed(ver, lvl, body, mask=1, bulk=bulk)))
    s.append((f"lv{lvl}_x1", seed(ver, lvl, body, explicit=[(0, 0xff)])))
    s.append((f"lv{lvl}_x4", seed(ver, lvl, body, explicit=[(0, 1), (5, 0x80), (300, 0x55), (65535, 0xaa)])))
    s.append((f"lv{lvl}_x16", seed(ver, lvl, body, explicit=[(i * 7, 0x11 * (i % 15 + 1)) for i in range(16)])))
    for f in FORMATS:
        s.append((f"lv{lvl}_f{f[0]:04x}_{f[1]:04x}", seed(ver, lvl, body, fmt=f)))
    return s


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    seeds = []
    for ver in VERSIONS:
        seeds += [(tag, ver, data) for tag, data in segment_seeds(ver)]
    for ver, lvl in LAYOUTS:
        seeds += [(tag, ver, data) for tag, data in layout_seeds(ver, lvl)]
    for n, (tag, ver, data) in enumerate(seeds):
        with open(os.path.join(out, f"s{n:03d}_{tag}_v{ver}"), "wb") as f:
            f.write(data)
    print(len(seeds), "seeds")


if __name__ == "__main__":
    main()
