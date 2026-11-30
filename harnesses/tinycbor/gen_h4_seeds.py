#!/usr/bin/env python3
# seeds for h4_enc_big.c: ctl[0] = output buffer size, then 5-byte records op, lencode, c2, c1, c0
# usage: gen_h4_seeds.py <out dir>
import os
import sys

PROGRAMS = {
    "bytes": [(0, 4, 0, 0, 0)],
    "text": [(1, 4, 0, 0, 1)],
    "mixed": [(0, 8, 0, 0, 2), (1, 2, 0, 0, 0)],
    "many": [(0, 1, 0, 0, 255), (1, 1, 0, 1, 0)],
    "ops": [(2, 3, 0, 0, 0), (3, 3, 0, 0, 3)],
}
SIZES = (0, 1, 9, 64, 255)


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    n = 0
    for name, recs in PROGRAMS.items():
        for size in SIZES:
            body = b"".join(bytes(r) for r in recs)
            with open(os.path.join(out, f"{name}_{size}"), "wb") as f:
                f.write(bytes([size]) + body)
            n += 1
    print(n, "seeds")


if __name__ == "__main__":
    main()
