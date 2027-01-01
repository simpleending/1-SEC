"""Writes pickles.json: small pickles made by Python itself, in every protocol.

The harmful ones are only written here and never opened. Even then they would
only print a word. Run with numpy installed: python make_pickles.py
"""
import base64
import collections
import datetime
import io
import json
import os
import pathlib
import pickle
import sys
import types

import numpy


class Call:
    def __init__(self, function, *args):
        self.call = function, args

    def __reduce__(self):
        return self.call


def deep(depth):
    v = "end"
    for _ in range(depth):
        v = [v]
    return v


class Net:
    def __init__(self):
        self.layers = [1, 2, 3]


Net.__module__, Net.__qualname__ = "shop.models", "Net"

sys.modules["shop"] = types.ModuleType("shop")
sys.modules["shop.models"] = m = types.ModuleType("shop.models")
m.Net = Net

WORD = "print('hello')"
HARMFUL = {
    "system": Call(os.system, "echo hello"),
    "exec": Call(exec, WORD),
    "eval": {"weights": [1.5, 2.5], "extra": Call(eval, WORD)},
    "getattr": Call(getattr, types.SimpleNamespace, "__subclasses__"),
    "import": Call(__import__, "os"),
    "run": Call(__import__("subprocess").run, ["echo", "hello"]),
    "rmtree": Call(__import__("shutil").rmtree, "no-such-folder"),
    "webbrowser": Call(__import__("webbrowser").open, "http://127.0.0.1:1/"),
    "runpy": Call(__import__("runpy").run_path, "no-such-file.py"),
    "socket": Call(__import__("socket").create_connection, ("127.0.0.1", 1)),
}
HARMLESS = {
    "reduce_mean": {"reduce_mean": 0.5, "global_step": 12, "os.system": "a text", "eval": "metrics"},
    "ordered": collections.OrderedDict(weight=[1.0, -2.0], bias=[0, 1 << 70, -5, 70000, None, True]),
    "numbers": {"when": datetime.datetime(2026, 5, 1), "path": pathlib.PurePosixPath("/data"), "set": {1, 2}, "frozen": frozenset("ab"), "bytes": b"\x80\x04raw", "more": bytearray(b"xy")},
    "arrays": {"w": numpy.arange(6, dtype="f4").reshape(2, 3), "s": numpy.float64(1.5), "o": numpy.array(["a", None], dtype=object)},
    "deep": deep(50),
    "long": {f"word {i}": i for i in range(300)},
}
out = {}
for protocol in range(6):
    for group, items in {"harmful": HARMFUL, "harmless": HARMLESS, "unknown": {"net": Net()}}.items():
        for name, value in items.items():
            try:
                out[f"{group}/{name}/{protocol}"] = base64.b64encode(pickle.dumps(value, protocol)).decode()
            except Exception as error:
                print("left out:", group, name, protocol, error)
out["harmless/random/4"] = base64.b64encode(pickle.dumps(numpy.random.RandomState(1), 4)).decode()
for name, array in {"harmless/npy numbers": numpy.arange(4), "harmful/npy objects": numpy.array([Call(exec, WORD)], dtype=object), "harmless/npy texts": numpy.array(["a", 2], dtype=object)}.items():
    f = io.BytesIO()
    numpy.save(f, array, allow_pickle=True)
    out[name] = base64.b64encode(f.getvalue()).decode()
here = pathlib.Path(__file__).with_name("pickles.json")
here.write_text(json.dumps(out, indent=0) + "\n", newline="\n")
print(len(out), here.stat().st_size)
