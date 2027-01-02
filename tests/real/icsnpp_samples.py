"""Turns the sample logs in the repositories of CISA's ICSNPP parsers into the
JSON lines that Zeek writes with LogAscii::use_json. They are tables that real
Zeek runs wrote from recorded traffic, so the names and values are not ours.

Some samples have no header. Their columns are the fields marked &log in the
Zeek script of the same repository.
"""
import glob
import json
import os
import re
import time

# log: repository, script, record with its columns
LOGS = {
    "modbus": ("modbus", None, None),
    "modbus_detailed": ("modbus", None, None),
    "modbus_mask_write_register": ("modbus", None, None),
    "modbus_read_write_multiple_registers": ("modbus", None, None),
    "dnp3": ("dnp3", None, None),
    "dnp3_control": ("dnp3", None, None),
    "s7comm": ("s7comm", None, None),
    "s7comm_plus": ("s7comm", None, None),
    "cip": ("enip", "scripts/icsnpp/enip/main.zeek", "CIP_Header"),
    "cip_identity": ("enip", "scripts/icsnpp/enip/main.zeek", "CIP_Identity_Item_Log"),
    "bacnet": ("bacnet", None, None),
    "opcua_binary": ("opcua-binary", "scripts/types.zeek", "OPCUA_Binary::Info_Log"),
}
ENDS = [("id.orig_h", "addr"), ("id.orig_p", "port"), ("id.resp_h", "addr"), ("id.resp_p", "port")]


def columns(script, record):
    with open(script, encoding="utf-8") as f:
        body = re.search(r"type\s+" + re.escape(record) + r"\s*:\s*record\s*\{(.*?)\n\s*\}", f.read(), re.S).group(1)
    out = []
    for name, kind in re.findall(r"^\s*(\w+)\s*:\s*([\w:]+(?:\[\w+\]| of \w+)?)[^#\n]*&log", body, re.M):
        if name != "packet_correlation_id" and not name.endswith("link_id"):  # random, so the samples leave them out
            out += ENDS if kind == "conn_id" else [(name, kind)]
    return out


def value(text, kind):
    if kind.startswith(("vector", "set")):
        inner = re.sub(r"^\w+\s*(\[|of )|\]$", "", kind)
        return [] if text == "(empty)" else [value(x, inner) for x in text.split(",")]
    if kind == "bool":
        return text == "T"
    if kind in ("count", "int", "port"):
        return int(text)
    if kind in ("time", "interval", "double"):
        return time.time() if "X" in text else float(text)  # the samples hide the time
    return re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), "" if text == "(empty)" else text)


def rows(path, fallback=None):
    """Every line of a table as the object that Zeek would write."""
    fields = []
    kinds = []
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for line in f:
            cells = line.rstrip("\n").split("\t")
            if cells[0] == "#fields":
                fields = cells[1:]
            elif cells[0] == "#types":
                kinds = cells[1:]
            elif line.strip() and not line.startswith("#"):
                names = list(zip(fields, kinds)) or fallback
                if not names or len(names) != len(cells):
                    raise ValueError(f"{path}: {len(cells)} columns, expected {len(names or [])}")
                yield {name: value(cell, kind) for (name, kind), cell in zip(names, cells) if cell != "-"}


def convert(repositories, out, logs=None):
    """Write <log>.log for each log and return the number of lines in each."""
    counts = {}
    for log, (repo, script, record) in (LOGS if logs is None else {name: LOGS[name] for name in logs}).items():
        folder = os.path.join(repositories, repo)
        fallback = columns(os.path.join(folder, script), record) if script else None
        lines = [row for path in sorted(glob.glob(f"{folder}/testing/baseline/*/{log}.log")) for row in rows(path, fallback or old_modbus(log))]
        with open(os.path.join(out, log + ".log"), "w", encoding="utf-8", newline="\n") as f:
            f.writelines(json.dumps(line) + "\n" for line in lines)
        counts[log] = len(lines)
    return counts


def old_modbus(log):
    """modbus.log of an older Zeek, as in the sample, has no number of the unit."""
    return [("ts", "time"), ("uid", "string")] + ENDS + [("func", "string"), ("exception", "string")] if log == "modbus" else None
