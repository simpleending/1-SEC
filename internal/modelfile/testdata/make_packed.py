"""Writes packed.json: one small harmless pickle and a longer text, packed by
Python in the ways that joblib and Python's own tools use.

Run with: python make_packed.py
"""
import base64
import bz2
import gzip
import hashlib
import json
import lzma
import pathlib
import pickle
import zlib


def text():
    """Repeats near and far, runs, and parts that cannot be packed."""
    n, out = 1, bytearray()
    for i in range(2500):
        n = (n * 1103515245 + 12345) & 0x7FFFFFFF
        if i % 17 == 0:
            out += bytes(((n >> s) * 31 + i) & 255 for s in range(17))
        elif i % 11 == 0:
            out += b"=" * (n % 700)
        elif len(out) > 20000 and i % 5 == 0:
            at = len(out) - 1 - n % 20000
            out += out[at:at + n % 90]
        else:
            out += b"weight_%d of layer %d;" % (n % 50, i % 9)
    return bytes(out)


noise, n = bytearray(), 7
for _ in range(70000):
    n = (n * 1103515245 + 12345) & 0x7FFFFFFF
    noise.append(n >> 16 & 255)
long = text()
# The middle cannot be packed, so that xz stores some parts as they are.
mixed = long[:5000] + bytes(noise) + long[:9000]
small = pickle.dumps({"weights": [1.5, 2.5], "name": "small"}, 4)


def ways(data, levels):
    yield from ((f"zlib {n}", zlib.compress(data, n)) for n in levels)
    yield "gzip", gzip.compress(data, 3, mtime=0)
    yield "bz2", bz2.compress(data, 3)
    yield from ((f"lzma {n}", lzma.compress(data, lzma.FORMAT_ALONE, preset=n)) for n in (0, 3, 9))
    yield from ((f"xz {n}", lzma.compress(data, lzma.FORMAT_XZ, preset=n)) for n in (0, 3, 9))
    yield "xz sha256", lzma.compress(data, lzma.FORMAT_XZ, lzma.CHECK_SHA256)
    yield "xz two streams", lzma.compress(data[:30]) + bytes(4) + lzma.compress(data[30:])
    other = [{"id": lzma.FILTER_LZMA2, "preset": 3, "lc": 1, "lp": 2, "pb": 0, "dict_size": 1 << 16}]
    yield "xz other numbers", lzma.compress(data, lzma.FORMAT_XZ, filters=other)


out = {"small/" + name: data for name, data in ways(small, range(10))}
out |= {"long/" + name: data for name, data in ways(long, ()) if name in ("lzma 3", "xz 3", "xz two streams", "xz other numbers")}
out["filter/xz delta"] = lzma.compress(small, lzma.FORMAT_XZ, filters=[{"id": lzma.FILTER_DELTA, "dist": 4}, {"id": lzma.FILTER_LZMA2, "preset": 3}])
# Forty megabytes of zeros in a few thousand bytes.
zeros = b"\x80\x04B" + (40 << 20).to_bytes(4, "little") + bytes(40 << 20)
out |= {"zeros/xz": lzma.compress(zeros, preset=9), "zeros/lzma": lzma.compress(zeros, lzma.FORMAT_ALONE, preset=9)}
out["mixed/xz 3"] = lzma.compress(mixed, preset=3)
out |= {"hash/long": hashlib.sha256(long).digest(), "hash/mixed": hashlib.sha256(mixed).digest()}
texts = {name: base64.b64encode(data).decode() for name, data in out.items()}
pathlib.Path(__file__).with_name("packed.json").write_text(json.dumps(texts, indent=0) + "\n", encoding="utf-8", newline="\n")
