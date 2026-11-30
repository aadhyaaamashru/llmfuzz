#!/usr/bin/env python3
import sys, os, glob, hashlib
src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
files = sorted(f for f in glob.glob(src) if 2 <= os.path.getsize(f) <= 400)
files.sort(key=lambda f: hashlib.md5(open(f,'rb').read()).hexdigest())
k = 0
def emit(hdr, body):
    global k
    open(os.path.join(out, "g%04d" % k), "wb").write(bytes(hdr) + body); k += 1
for i, f in enumerate(files[:260]):
    d = open(f, 'rb').read(); sel, xml = d[0], d[1:]
    h = hashlib.md5(d).digest()
    b0 = (sel & 3) if i % 3 else (h[0] & 7)
    if i % 2: b0 |= 8 | (h[1] & 0x30)
    if i % 5 == 0: b0 |= 0x40 | (h[2] & 0x80)
    b1 = h[3]; b2 = (h[4] & 0xf4) | (h[5] & 3 if i % 4 == 0 else 0); b3 = h[6]
    emit([b0, b1, b2, b3], xml)
    if i % 6 == 0:
        try: txt = xml.decode('utf-8')
        except UnicodeDecodeError: continue
        emit([b0, b1 & 0xf3, b2, b3], b'\xff\xfe' + txt.encode('utf-16-le'))
        emit([b0, (b1 & 0xf3) | 4, b2, b3], b'\xfe\xff' + txt.encode('utf-16-be'))
base = '<?xml version="1.0" encoding="utf-16"?><a id="1" type="real">1.5 2,5 \U0001F600<b type="custom">c!</b><i type="integer">12 0x10</i>&nbsp;&#x1F600;&lt;<!-- c --><![CDATA[d]]><?pi x?></a>'
emit([0x06, 0x80, 0x01, 9], base.encode('utf-8'))
emit([0x06, 0xc0, 0x02, 9], b'\xff\xfe' + base.encode('utf-16-le'))
emit([0x4e, 0xc4, 0x00, 9], b'\xfe\xff' + base.encode('utf-16-be'))
emit([0x03, 0x00, 0x02, 3], b'<?xml version="1.0"?><r>1.25 -3.5 1e5 .5 12345678901234567890.123</r>')
emit([0x03, 0x00, 0x01, 3], b'<?xml version="1.0"?><r>1.25 -3.5 0.000001 100000000</r>')
emit([0x44, 0x4c, 0x04, 30], b'<c>custom data</c><c>#nosave</c>')
print(k)
