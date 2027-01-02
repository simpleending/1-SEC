"""1sec scan dataset --odd-labels, with public labelled texts.

The test turns 2 % of the labels and so knows which rows are wrong. All other
hints count as wrong, also when the public label itself is a mistake.

The limits in internal/datasetscan/odd.go were chosen with the short messages,
the bank questions and the film reviews. The news were not looked at before the first run.

Texts that are far from all others were tried too and left out. A text was named
when its ten closest texts were less than 0.3 times as close as is usual. With 1 %
of texts from another source in the file, this found 105 of 174 among the bank
questions, 2 of 153 among the messages, and none of 318 among the films and of
228 among the news: texts from elsewhere use everyday words too.

Needs: ONESEC_BIN, DATASETS, a folder with the files of real-models.yml.
"""
import csv
import json
import os
import random
import subprocess
import sys
import tempfile
import time

BIN, FROM = os.environ["ONESEC_BIN"], os.environ["DATASETS"]
WORK = tempfile.mkdtemp(prefix="odd-")
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("PASS" if good else "FAIL"), "ODD", f"{name}: {detail}", flush=True)


def source(name):
    return open(os.path.join(FROM, name), encoding="latin-1" if name.startswith("rt.") else "utf-8", newline="")


def load():
    sets = {"messages": [tuple(reversed(line.rstrip("\n").split("\t", 1))) for line in source("sms.tsv") if "\t" in line]}
    bank = [(r["text"], r["category"]) for r in csv.DictReader(source("banking.csv"))]
    some = sorted({label for _, label in bank})[:45]  # more than 50 labels are no classes for 1-SEC
    sets["bank"] = [r for r in bank if r[1] in some]
    sets["films"] = [(line.strip(), kind) for kind in ("pos", "neg") for line in source("rt." + kind)]
    sets["news"] = [(title + " " + text, label) for label, title, text in csv.reader(source("ag_test.csv"))]
    # Copies are never hints, so they are left out to count right.
    return {name: list({text.lower(): (text, label) for text, label in rows}.values()) for name, rows in sets.items()}


def scan(rows, *more):
    path = os.path.join(WORK, "rows.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for text, label in rows:
            f.write(json.dumps({"text": text, "label": label}) + "\n")
    start = time.time()
    run = subprocess.run([BIN, "scan", "dataset", path, "--odd-labels", "--limit", "10000", "--json", *more], capture_output=True, text=True, timeout=600)
    if run.returncode not in (0, 3):
        sys.exit(f"the scan failed: {run.stderr}")
    return json.loads(run.stdout), time.time() - start


def lines(found):
    return [e["line"] - 1 for e in found["examples"]]


def turn(rows, seed):
    """2 % of the labels become another one of the same file."""
    rng, rows = random.Random(seed), list(rows)
    labels = sorted({label for _, label in rows})
    wrong = set(rng.sample(range(len(rows)), len(rows) // 50))
    for i in wrong:
        rows[i] = (rows[i][0], rng.choice([x for x in labels if x != rows[i][1]]))
    return rows, wrong


def turned_labels(sets):
    found = {}
    for name, rows in sets.items():
        right = hints = all_wrong = top = 0
        for seed in range(3):
            changed, wrong = turn(rows, seed)
            out, seconds = scan(changed)
            at = lines(out["odd_labels"])
            right, hints, all_wrong = right + len(wrong & set(at)), hints + len(at), all_wrong + len(wrong)
            top += len(wrong & set(at[:20]))
        found[name] = (right, hints - right, all_wrong, top)
        print(f"     ODD labels, {name}: {len(rows)} texts, 3 runs: {right} of {all_wrong} turned labels found, {hints - right} wrong hints, "
              f"{top} of the first 3 x 20 hints right, {seconds:.1f} s", flush=True)
        if name == "films":
            check("labels that the words do not show", hints == 0 and any("say nothing about a wrong one" in n for n in out["not_checked"]), out["not_checked"])
    # A bit below the first result, to see when a change makes it worse.
    for name, share, precise, first in (("messages", .8, .6, 55), ("bank", .25, .65, 45), ("news", .4, .35, 35)):
        right, bad, everything, top = found[name]
        check(f"turned labels, {name}", right >= share * everything and right >= precise * (right + bad) and top >= first, found[name])
    out, _ = scan(sets["news"])
    print("     ODD labels, news without a turned one:", out["odd_labels"]["count"], "hints", flush=True)


def large(sets):
    """More texts than the sample holds: they are made of shuffled news."""
    rng = random.Random(3)
    rows = []
    for n in range(8):
        for text, label in sets["news"]:
            words = text.split()
            rng.shuffle(words)
            rows.append((" ".join(words), label))
    out, seconds = scan(rows)
    check("a large file", out["odd_labels"]["compared"] == 20000 and any("sample" in n for n in out["not_checked"]) and seconds < 120,
          f"{len(rows)} rows, {seconds:.1f} s, {out['not_checked']}")
    again, _ = scan(rows)
    check("the same file gives the same hints", again["odd_labels"] == out["odd_labels"])
    plain = subprocess.run([BIN, "scan", "dataset", os.path.join(WORK, "rows.jsonl"), "--json"], capture_output=True, text=True, timeout=600)
    check("not without being asked", "odd_labels" not in json.loads(plain.stdout))


sets = load()
turned_labels(sets)
large(sets)
print(f"ODD: {sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(not all(results))
