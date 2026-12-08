#!/usr/bin/env python3
# seeds for fuzz_cbor_reader_api: op byte, 3 flag bytes, then a cbor stream
# usage: gen_reader_seeds.py <out dir>
import os
import sys

CBOR = [
    "a26161016162820203", "9f0102ff", "bf6161f5ff", "5f42010243030405ff", "7f616161626163ff",
    "c1fb41d452d9ec200000", "d8184401020304", "f97e00", "fa7f800000", "fb7ff0000000000000", "f6f7f4f5e0f8ff",
    "1bffffffffffffffff3bffffffffffffffff", "8301820203820405", "a201020304",
    "c074323031332d30332d32315432303a30343a30305a",
    "d9d9f7a1616182f93c00fb3ff199999999999a", "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
    "836161626263636162630a", "a3616101636b65790261626161", "82410042010200", "84d74100420102f500",
    "a2c16161016162c2420102", "8263616263c163616263", "01", "6161", "4161", "80", "a0", "9fff", "bfff", "c101",
]
FLAGS = ((0, 0, 0), (0xff, 0xff, 0xff))


def main():
    out = sys.argv[1]
    i = 0
    for x in CBOR:
        d = bytes.fromhex(x)
        for op in range(13):
            for fl in FLAGS:
                with open(os.path.join(out, f"s{op:02d}_{i:03d}"), "wb") as f:
                    f.write(bytes([op]) + bytes(fl) + d)
                i += 1
    print(i)


if __name__ == "__main__":
    main()
