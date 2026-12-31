import collections, glob, json, subprocess, sys
STATUS = {"known_affected": "A", "first_affected": "A", "last_affected": "A", "fixed": "F", "first_fixed": "F",
          "known_not_affected": "N", "under_investigation": "U"}

def walk(branches, at, exact, out):
    for b in branches or []:
        cat, nxt, ok = b.get("category"), dict(at), exact
        if cat in ("vendor", "product_name", "product_version"):
            ok = exact and cat not in at
            nxt[cat] = b.get("name")
        elif cat != "product_family":
            ok = False
        p = b.get("product")
        if p and ok and len(nxt) == 3:
            out[p["product_id"]] = (nxt["vendor"], nxt["product_name"], nxt["product_version"])
        walk(b.get("branches"), nxt, ok, out)

def links(doc):
    products = {}
    walk(doc.get("product_tree", {}).get("branches"), {}, True, products)
    out = collections.defaultdict(set)
    for v in doc.get("vulnerabilities", []):
        for group, ids in (v.get("product_status") or {}).items():
            for i in ids:
                if i in products and group in STATUS:
                    out[products[i]].add(STATUS[group])
    return products, out

found = []
for path in glob.glob("csaf_files/OT/white/*/*.json"):
    try:
        doc = json.load(open(path, encoding="utf-8"))
        products, out = links(doc)
    except Exception:
        continue
    if out:
        kinds = set().union(*out.values())
        found.append((path, doc["document"]["tracking"], len(products), dict(out), kinds))
print("with exact versions:", len(found))
for want in ("N", "F"):
    rows = [f for f in found if "A" in f[4] and want in f[4]]
    print(f"A+{want}: {len(rows)}")
    for path, t, n, out, _ in sorted(rows, key=lambda r: r[0], reverse=True)[:6]:
        sample = sorted({(k, "".join(sorted(v))) for k, v in out.items()}, key=lambda x: x[1])
        a = [s for s in sample if s[1] == "A"][:2]
        b = [s for s in sample if s[1] == want][:2]
        print(path, t["version"], t["status"], n, a, b)
a = [f for f in found if f[4] == {"A"}]
print("A only:", len(a))
for path, t, n, out, _ in sorted(a, key=lambda r: r[0], reverse=True)[:8]:
    print(path, t["version"], n, list(out)[:3])
# Real revisions whose statements about an exact version changed.
count = 0
for path, t, *_ in sorted(found, key=lambda r: r[0], reverse=True):
    if count >= 8 or len(t.get("revision_history", [])) < 2:
        continue
    log = subprocess.run(["git", "log", "--format=%H", "--", path], capture_output=True, text=True).stdout.split()
    if len(log) < 2:
        continue
    new = links(json.load(open(path, encoding="utf-8")))[1]
    for old_commit in log[1:]:
        try:
            old_doc = json.loads(subprocess.run(["git", "show", f"{old_commit}:{path}"], capture_output=True, encoding="utf-8", check=True).stdout)
            old = links(old_doc)[1]
        except Exception:
            continue
        changed = [(k, "".join(sorted(old.get(k, "-"))), "".join(sorted(new.get(k, "-")))) for k in set(old) | set(new) if old.get(k) != new.get(k)]
        if changed:
            count += 1
            print("REVISION", path, old_commit, old_doc["document"]["tracking"]["version"], "->", t["version"], sorted(changed, key=str)[:4])
            break
