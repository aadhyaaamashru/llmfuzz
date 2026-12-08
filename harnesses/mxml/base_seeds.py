#!/usr/bin/env python3
# base mxml seeds: one selector byte, then an xml document
# usage: base_seeds.py <mxml source dir> <out dir>
import glob
import os
import sys

DOCS = [
    b'<?xml version="1.0" encoding="utf-8"?><a id="1"><b>text &amp; &lt;x&gt; &#65;&#x42;</b><c/><!-- c --><![CDATA[raw]]></a>',
    b"<!DOCTYPE a [<!ENTITY e \"v\">]><a x=\"1\" y='2'><b id=\"q\">123</b><b>4.5e3</b><?pi data?></a>",
    b"<a><b><c><d>deep</d></c></b></a>",
    b"<a>1 2 3 -4 0x10</a>",
    b"<a>1.5 -2.5e10 nan inf .5</a>",
    b'<a b="&quot;&apos;&nbsp;&#1234567;"/>',
]
SELECTORS = (0, 1, 2, 3, 4, 0x38)


def main():
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    docs = list(DOCS)
    # the library's own afl inputs and test file, when small
    for f in sorted(glob.glob(os.path.join(src, "afl-input", "*"))) + [os.path.join(src, "test.xml")]:
        if os.path.isfile(f) and os.path.getsize(f) < 8000:
            with open(f, "rb") as fh:
                docs.append(fh.read())
    i = 0
    for d in docs:
        for sel in SELECTORS:
            with open(os.path.join(out, f"s{i:03d}"), "wb") as fh:
                fh.write(bytes([sel]) + d)
            i += 1
    print(i, "seeds")


if __name__ == "__main__":
    main()
