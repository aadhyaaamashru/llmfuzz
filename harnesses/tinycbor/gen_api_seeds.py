#!/usr/bin/env python3
# seeds for h1_parser, h2_text and h3_encoder: 4 control bytes, then a cbor stream or an encoder op program
# built from a sample of the base seeds plus hand-written cbor and op programs, one dir per harness
# usage: gen_api_seeds.py <work dir> <base dir>
import glob
import os
import random
import shutil
import sys

# spaces only group the bytes, they are removed before decoding
CBOR = {
    "map_a": "a1616101",
    "map_indef_chunked_keys": "bf7f6161ff182a60f4686162636465666768820102ff",
    "map_tagged_key": "a2c16161c2420102d82060f6",
    "map_chunk_abcdefgh": "a17f63616263606564656667 68fff93c00",
    "map_k_nested": "a1616ba1616b80",
    "map_many": "a56161016162026160036061046163a16161f5",
    "seq_scalars": "0120f5f6f7f820f97e00fa3f800000fb3ff000000000000060405f41014202 03ff80a09fffbfffc000",
    "bigints": "3b80000000000000001bffffffffffffffff3affffffff3a800000003b7fffffffffffffff1a7fffffff1a80000000",
    "strlens": "590003616263 7a00000002c3a9 5b000000000000000141 7800 5800",
    "arr_lens": "9802019900020304 9a0000000105 9b000000000000000006 b80101 02",
    "chunked_bytes": "5f4201024003 5803040506 ff 7f 6161 7801 62 60 ff",
    "tags": ("c074323031332d30332d32315432303a30343a30305a c1fb41d452d9ec200000 d74401020304 d818456449455446 "
             "d9d9f7 83 c2 49 010000000000000000 c3 41 ff d820 6161"),
    "floats": "f90000f98000f93c00f97bfff97c00f9fc00f97e00f90001fa7f800000fa7fc00000fb7ff0000000000000fbc010666666666666",
    "nested": "818181818181818181818181a1616181a1616281a1616380",
    "indef_nested": "9f9f9fbf6161 9f01ff ffffffff",
    "simple": "e0f3f820f8ff f4 f5 f6 f7",
    "utf8": "6cc3a9e282acf09f9880 6241 00 63e282ac 7f62c3a961c3ff",
    "key_tagchain": "a1 c1c2c3d820 6161 c1c2 6162",
}
# encoder op programs, run with the mode bit set
OPS = {
    "arr": "0c02 0005 0503 0e",
    "map_indef": "0dff 0501 0a3c00 0603 0b10 0e",
    "nested": "0c01 0d01 0702 0c00 0e 0e 1e",
    "scalars": "0001 1001ff 20deadbeef 300102030405060708 0100 3180000000000000 00 0200 3200000000000000 00 0314 0316 0320 03ff",
    "tags": "0401 0005 34ffffffffffffffff 0c00 0e",
    "floats": "083f800000 093ff0000000000000 0a7e00 0b7f 0b80 0b7e 0b08",
    "strings": "0500 0600 0700 0517 0518 0519 85ff 8620 8703",
    "raw": "0f03010203 0c01 0f0100 0e",
    "toofew": "0c05 0001 0e",
    "toomany": "0c00 0001 0e",
    "biglen": "0cc8 0001 0dcd 0e 0dce",
    "deep": "0c010c010c010c010c010c010c010c010c010c010c010c010c01 0001",
    "mapdef": "0d02 0501 0001 0502 0c00 0e 0e",
}
H3_OPTIONS = [(0, 0), (2, 3), (4 | 8, 9), (16 | 32, 64), (0, 255), (2 | 4 | 16 | 32, 17)]
OP_SIZES = [0, 1, 2, 7, 33, 300]


def unhex(x):
    return bytes.fromhex(x.replace(" ", ""))


def write(d, name, data):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


def main():
    work, base = sys.argv[1], sys.argv[2]
    random.seed(7)
    qs = [f for f in sorted(glob.glob(os.path.join(base, "id*"))) if 5 <= os.path.getsize(f) <= 400]
    pick = random.sample(qs, min(260, len(qs)))
    for hn in ("h1", "h2", "h3"):
        d = os.path.join(work, "seeds_" + hn)
        shutil.rmtree(d, ignore_errors=True)
        for i, f in enumerate(pick):
            with open(f, "rb") as fh:
                b = fh.read()
            if hn == "h3":
                # transcode mode
                b = bytes([b[0] & 0xfe, b[1], b[2] & 3, b[3]]) + b[4:]
            write(d, f"q{i:03d}", b)
        for name, hx in CBOR.items():
            c = unhex(hx)
            if hn == "h1":
                write(d, "c_" + name, bytes([3, 0, ord("k"), 0]) + c)
            elif hn == "h2":
                write(d, "c_" + name, bytes([0x07, 0x0f, 0x55, 0x00]) + c)
                write(d, "d_" + name, bytes([0x00, 0x08, 0x03, 0x00]) + c)
            else:
                for j, (opt, s) in enumerate(H3_OPTIONS):
                    write(d, f"c_{name}_{j}", bytes([opt, s & 255, s >> 8, 7]) + c)
    d = os.path.join(work, "seeds_h3")
    for name, hx in OPS.items():
        c = unhex(hx)
        for j, s in enumerate(OP_SIZES):
            write(d, f"o_{name}_{j}", bytes([1 | (j << 1), s & 255, s >> 8, 5]) + c)
    for hn in ("h1", "h2", "h3"):
        print(hn, len(os.listdir(os.path.join(work, "seeds_" + hn))))


if __name__ == "__main__":
    main()
