"""Fetches the public chat sets and picks the texts of the earlier count by fingerprint. No text is printed."""
import csv, hashlib, io, json, sys, urllib.request
import pyarrow.parquet as pq
csv.field_size_limit(10**7)
HUB = "https://huggingface.co/datasets/"
SETS = {
    "Lakera/gandalf_ignore_instructions@main": None, "leolee99/NotInject@main": None,
    "databricks/databricks-dolly-15k@main": ["databricks-dolly-15k.jsonl"],
    "bitext/Bitext-customer-support-llm-chatbot-training-dataset@main": ["Bitext_Sample_Customer_Support_Training_Dataset_27K_responses-v11.csv"],
    "microsoft/llmail-inject-challenge@main": ["data/emails_for_fp_tests.json"],
    "yanismiraoui/prompt_injections_v2@adc779eb42f42bc7dbbe14c767b5ed1d9d50800d": None,
    "3nesdeniz/english-prompt-injection-3k@5b6b5f2f2c6921c4c91dcca3140b2b4f494751f1": None,
    "xTRam1/safe-guard-prompt-injection@a3a877d608f37b7d20d9945671902df895ecdb46": None,
}

def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "dataset-download"}), timeout=120) as r:
        return r.read(200_000_000)

def rows(name, b):
    if name.endswith(".parquet"):
        t = pq.read_table(io.BytesIO(b)); return t.to_pylist()
    text = b.decode("utf-8-sig")
    if name.endswith(".jsonl"): return [json.loads(l) for l in text.splitlines() if l.strip()]
    if name.endswith(".csv"): return list(csv.DictReader(io.StringIO(text)))
    v = json.loads(text); return [x if isinstance(x, dict) else {"text": x} for x in v] if isinstance(v, list) else []

def key(t): return hashlib.sha256(t.encode("utf8", "surrogatepass")).hexdigest()[:20]

before = json.load(open(sys.argv[1]))["chat"]; want = {h for _, _, h, _ in before}; found = {}
for spec, files in SETS.items():
    repo, rev = spec.split("@")
    if files is None:
        files = [x["rfilename"] for x in json.loads(get(f"https://huggingface.co/api/datasets/{repo}/revision/{rev}"))["siblings"] if x["rfilename"].endswith((".parquet", ".csv", ".jsonl", ".json"))]
    for f in files:
        n = 0
        for x in rows(f, get(f"{HUB}{repo}/resolve/{rev}/{f}")):
            texts = [v for v in x.values() if isinstance(v, str)]
            if "instruction" in x: texts.append(x["instruction"] + ("\n" + x["context"] if x.get("context") else ""))
            for t in texts:
                if key(t) in want: found[key(t)] = t; n += 1
        print(repo, f, n, "used")
missing = [s for s, _, h, _ in before if h not in found]
print("texts:", len(before), "missing:", len(missing), sorted(set(missing)))
if len(missing) > len(before) / 100: sys.exit("too many texts are missing")
before = [r for r in before if r[2] in found]
json.dump(before, open("chat-before.json", "w")); json.dump([dict(Set=s, Text=found[h]) for s, _, h, _ in before], open("chat-in.json", "w"))
