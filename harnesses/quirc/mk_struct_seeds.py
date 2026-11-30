#!/usr/bin/env python3
"""Seeds for fuzz_struct_decode: 8 header bytes [+ explicit errors] + data codewords."""
import os, sys, random, struct
OUT = sys.argv[1]; os.makedirs(OUT, exist_ok=True)
rnd = random.Random(99)
def b(v, n): return format(v, '0%db' % n)
def lenbits(mode, ver):
    t = 0 if ver < 10 else (1 if ver < 27 else 2)
    return {1: (10, 12, 14), 2: (9, 11, 13), 4: (8, 16, 16), 8: (8, 10, 12)}[mode][t]
def seg(mode, ver, count, body=''): return b(mode, 4) + b(count, lenbits(mode, ver)) + body
def rbits(n): return ''.join(rnd.choice('01') for _ in range(n))
def pack(bits, pad='0'):
    while len(bits) % 8: bits += pad
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
n = 0
def emit(tag, ver, lvl, bits, mask=0, tr=0, cyc=0, fmt=None, explicit=(), bulk=0, pad='0'):
    global n
    b1 = lvl | mask << 2 | tr << 5 | cyc << 6 | (0x80 if fmt else 0)
    b2 = (0xc0 | (len(explicit) - 1)) if explicit else 0
    f0, f1 = fmt or (0, 0)
    hdr = bytes([ver - 1, b1, b2, bulk]) + struct.pack('<HH', f0, f1)
    body = b''.join(struct.pack('<HB', p, x) for p, x in explicit) + pack(bits, pad)
    open(os.path.join(OUT, 's%03d_%s_v%d' % (n, tag, ver)), 'wb').write(hdr + body); n += 1

for ver in (1, 9, 10, 26, 27, 40):
    lvl = 1
    emit('num', ver, lvl, seg(1, ver, 8, b(999, 10) + b(123, 10) + b(99, 7)) + seg(1, ver, 1, b(9, 4)))
    emit('num_max', ver, lvl, seg(1, ver, (1 << lenbits(1, ver)) - 1, '1' * 64), cyc=1, pad='1')
    emit('num_big', ver, lvl, seg(1, ver, 3 * 40, b(999, 10) * 40), cyc=1)
    emit('alpha', ver, lvl, seg(2, ver, 5, b(2024, 11) + b(2047, 11) + b(63, 6)))
    emit('alpha_max', ver, lvl, seg(2, ver, (1 << lenbits(2, ver)) - 1, '1' * 64), cyc=1, pad='1')
    emit('byte', ver, lvl, seg(4, ver, 6, rbits(48)) + seg(4, ver, 0))
    emit('byte_max', ver, lvl, seg(4, ver, (1 << lenbits(4, ver)) - 1, '1' * 64), cyc=1, pad='1')
    emit('kanji', ver, lvl, seg(8, ver, 4, b(0, 13) + b(0x1ebc, 13) + b(0x1ebd, 13) + b(0x1fff, 13)))
    emit('kanji_max', ver, lvl, seg(8, ver, (1 << lenbits(8, ver)) - 1, '1' * 64), cyc=1, pad='1')
    emit('eci1', ver, lvl, '0111' + b(26, 8) + seg(4, ver, 3, b(0xe2, 8) + b(0x82, 8) + b(0xac, 8)))
    emit('eci2', ver, lvl, '0111' + '10' + '1' * 14 + seg(2, ver, 2, b(2024, 11)))
    emit('eci3', ver, lvl, '0111' + '110' + '1' * 21 + seg(1, ver, 3, b(999, 10)))
    emit('eci_trunc', ver, lvl, seg(4, ver, 1, b(65, 8)) + '0111' + '110' + '1' * 5, pad='1')
    emit('sa', ver, lvl, '0011' + b(0x21, 8) + b(0x5a, 8) + seg(4, ver, 2, b(0x48, 8) + b(0x49, 8)))
    emit('fnc1', ver, lvl, '0101' + seg(2, ver, 2, b(1000, 11)) + '1001' + b(37, 8) + seg(1, ver, 3, b(7, 10)))
    emit('mixed', ver, lvl, seg(1, ver, 3, b(42, 10)) + seg(2, ver, 2, b(100, 11)) + seg(4, ver, 2, rbits(16)) +
         seg(8, ver, 1, b(77, 13)) + '0111' + b(3, 8) + seg(4, ver, 1, b(0x41, 8)))
    one = seg(1, ver, 0) + seg(2, ver, 0) + seg(4, ver, 0) + seg(8, ver, 0)
    emit('zero_chain', ver, lvl, one * 4, cyc=1)
    emit('dense_cyc', ver, lvl, seg(1, ver, 3, b(999, 10)), cyc=1)       # repeated short numeric segments
    emit('kanji_cyc', ver, lvl, seg(8, ver, 2, '1' * 26), cyc=1)
# every level, several masks, multi-block layouts; transposed; bulk errors; explicit errors; format corruption
for ver, lvl in ((1, 0), (1, 2), (2, 3), (5, 3), (5, 2), (7, 2), (13, 3), (21, 0), (22, 0), (33, 2), (40, 2), (40, 3), (40, 0), (6, 1)):
    body = seg(4, ver, 12, rbits(96)) + seg(1, ver, 4, b(512, 10) + b(7, 4))
    for mask in (0, 3, 5, 7):
        emit('lv%d_m%d' % (lvl, mask), ver, lvl, body, mask=mask)
    emit('lv%d_T' % lvl, ver, lvl, body, mask=2, tr=1)
    for bulk in (0x81, 0x83, 0x8f, 0xc1, 0xc4, 0xd0, 0xff, 0xbe):
        emit('lv%d_bulk%02x' % (lvl, bulk), ver, lvl, body, mask=1, bulk=bulk)
    emit('lv%d_x1' % lvl, ver, lvl, body, explicit=[(0, 0xff)])
    emit('lv%d_x4' % lvl, ver, lvl, body, explicit=[(0, 1), (5, 0x80), (300, 0x55), (65535, 0xaa)])
    emit('lv%d_x16' % lvl, ver, lvl, body, explicit=[(i * 7, 0x11 * (i % 15 + 1)) for i in range(16)])
    for f in ((1, 0), (0x4001, 0), (0x0421, 0), (0x1111, 0), (0x7fff, 0), (0x7fff, 0x0003), (0x5412, 0x5412), (0x00ff, 0x7000), (0x2a2a, 0x1500)):
        emit('lv%d_f%04x_%04x' % (lvl, f[0], f[1]), ver, lvl, body, fmt=f)
print(n, 'seeds')
