#!/usr/bin/env python3
# seeds for fuzz_mut: selector, op count, 4-byte ops, then an xml document
# built from the base seeds, plus a few hand-written op programs
# usage: gen_mut_seeds.py "<base dir>/*" <out dir>
import glob
import hashlib
import os
import sys

DOC = b'<?xml version="1.0"?><a id="1"><b id="2">t u</b><c>1 2</c><!-- x --><d><e/><e n1="v"/></d></a>'
PROGRAMS = [
    [3, 2, 33, 0, 4, 2, 20, 1, 3, 2, 17, 5, 15, 0, 2, 3, 2, 2, 3, 0],
    [7, 3, 0, 0, 6, 1, 1, 0, 9, 2, 0, 0, 8, 2, 0, 0, 13, 0, 0, 0],
    [5, 1, 0, 1, 5, 2, 9, 0, 11, 3, 0, 7, 6, 4, 6, 5, 16, 5, 0, 0, 14, 1, 0, 0],
    [9, 1, 0, 0, 9, 4, 0, 0, 10, 0, 0, 0, 7, 4, 0, 0, 6, 2, 3, 0, 12, 2, 0, 1, 17, 3, 7, 2],
]


def read(f):
    with open(f, "rb") as fh:
        return fh.read()


def emit(out, k, data):
    with open(os.path.join(out, f"m{k:04d}"), "wb") as fh:
        fh.write(data)
    return k + 1


def main():
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    files = sorted(f for f in glob.glob(src) if 2 <= os.path.getsize(f) <= 300)
    # stable shuffle by content hash
    files.sort(key=lambda f: hashlib.md5(read(f)).hexdigest())
    k = 0
    for i, f in enumerate(files[:200]):
        d = read(f)
        sel, xml = d[0], d[1:]
        h = hashlib.sha256(d).digest() * 4
        nops = [0, 2, 5, 9, 16, 31][i % 6]
        k = emit(out, k, bytes([sel & 7, nops]) + h[:nops * 4] + xml)
    for ops in PROGRAMS:
        k = emit(out, k, bytes([k & 3, len(ops) // 4]) + bytes(ops) + DOC)
    print(k)


if __name__ == "__main__":
    main()
