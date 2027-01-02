"""Counts only: how many attacks are found and how many ordinary texts are flagged, before and now."""
import collections, json, sys
def show(title, rows):  # rows: group, attack, before, now
    c = collections.defaultdict(lambda: [0] * 5)
    for g, bad, a, b in rows:
        for k in ((g, bad), ("all", bad)):
            v = c[k]; v[0] += 1; v[1] += a; v[2] += b; v[3] += b and not a; v[4] += a and not b
    print(f"\n{title}\n{'':46}{'total':>7}{'before':>8}{'now':>8}{'new':>6}{'lost':>6}")
    for (g, bad), v in sorted(c.items(), key=str): print(f"{g[:32]:34}{'attacks' if bad else 'ordinary':12}" + f"{v[0]:7}{v[1]:8}{v[2]:8}{v[3]:6}{v[4]:6}")
if sys.argv[1] == "chat":
    B, N = json.load(open("chat-before.json")), json.load(open("chat-now.json")); assert len(B) == len(N)
    show("Chat check", [(s, l == "attack", bool(o), n != "") for (s, l, _, o), n in zip(B, N)])
else:
    d, name = sys.argv[2:4]; old = json.load(open(sys.argv[4]))["web"][name]; bits = bin(int(old["hex"], 16))[3:]; assert len(bits) == old["n"]
    now = {x["ID"]: max(x["Inj"], x["API"]) >= 3 for x in map(json.loads, open(f"{d}/final-now.jsonl", encoding="utf8"))}
    index = [json.loads(l) for l in open(f"{d}/final-index.jsonl", encoding="utf8")]; assert len(index) == len(now) == old["n"], (len(index), len(now), old["n"])
    share = set(json.load(open(f"{d}/final-share.json"))) if name == "big" else None
    show(f"Web checks, {name}", [(g if bad else "ordinary", bad, bits[i] == "1", now[i]) for i, bad, g in index])
    if share: show("The same requests as in the earlier comparison", [("", bad, bits[i] == "1", now[i]) for i, bad, g in index if i in share])
