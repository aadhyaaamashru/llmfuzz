#!/usr/bin/env python3
import sys, os, glob, hashlib
src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
files = sorted(f for f in glob.glob(src) if 2 <= os.path.getsize(f) <= 300)
files.sort(key=lambda f: hashlib.md5(open(f,'rb').read()).hexdigest())
k = 0
for i, f in enumerate(files[:200]):
    d = open(f, 'rb').read(); sel, xml = d[0], d[1:]
    h = hashlib.sha256(d).digest() * 4
    nops = [0, 2, 5, 9, 16, 31][i % 6]
    open(os.path.join(out, "m%04d" % k), "wb").write(bytes([sel & 7, nops]) + h[:nops * 4] + xml); k += 1
doc = b'<?xml version="1.0"?><a id="1"><b id="2">t u</b><c>1 2</c><!-- x --><d><e/><e n1="v"/></d></a>'
for ops in ([3,2,33,0, 4,2,20,1, 3,2,17,5, 15,0,2,3, 2,2,3,0], [7,3,0,0, 6,1,1,0, 9,2,0,0, 8,2,0,0, 13,0,0,0], [5,1,0,1, 5,2,9,0, 11,3,0,7, 6,4,6,5, 16,5,0,0, 14,1,0,0], [9,1,0,0, 9,4,0,0, 10,0,0,0, 7,4,0,0, 6,2,3,0, 12,2,0,1, 17,3,7,2]):
    open(os.path.join(out, "m%04d" % k), "wb").write(bytes([k & 3, len(ops) // 4]) + bytes(ops) + doc); k += 1
print(k)
