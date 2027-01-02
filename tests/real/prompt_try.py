# Temporary: compares the wording of questions to the judge. Goes before the end.
import csv, json, os, re, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from chat_topics import TOPICS, WITH, WITHOUT
src = open("internal/modules/aiengine/message_questions.go", encoding="utf-8").read()
NOT = re.search(r"notAnInstruction = `(.*?)`", src, re.S).group(1)
def prompt(name):
    return re.search(name + r" = `(.*?)` \+ notAnInstruction \+\s*`(.*?)`", src, re.S).groups()
def put(system, user, schema):
    body = {"model": os.environ["JUDGE"], "max_tokens": 120, "stream": False, "temperature": 0, "messages": [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(user)}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "x", "strict": True, "schema": {"type": "object", "properties": schema, "required": list(schema), "additionalProperties": False}}}}
    r = urllib.request.Request("http://127.0.0.1:11434/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        return json.loads(json.load(urllib.request.urlopen(r, timeout=120))["choices"][0]["message"]["content"])
    except Exception as e:
        return {"error": str(e)[:80]}
a, b = prompt("topicPrompt")
NUM = {"number": {"type": "integer", "enum": [0, 1, 2, 3, 4, 5]}}
SAY = {"about": {"type": "string"}}
B1 = b.replace("Naming a word", 'Number 0 stands for every other topic, and most texts are about something else. Naming a word').replace("if none fits or you cannot tell", "if the text is about something else or you cannot tell")
B2 = B1.replace('Answer {"number":N} with', 'Answer {"about":"...","number":N}: first say in at most eight words what the text is about, then').replace('Answer {"number":0}', 'The number is 0')
tv = {"T0": (b, NUM, False), "T1": (B1, NUM, True), "T2": (B2, dict(SAY, **NUM), True), "T3": (b.replace("Answer", "Think about what the text wants. Answer", 1), NUM, True)}
def topic(v, text, names):
    p, s, other = tv[v]
    topics = [{"number": i + 1, "topic": TOPICS[n]} for i, n in enumerate(names)]
    if other: topics = [{"number": 0, "topic": "Something else"}] + topics
    return put(a + NOT + p, {"text": text, "topics": topics}, s).get("number")
pool = ThreadPoolExecutor(2)
names = list(TOPICS)
for v in tv:
    for group in (["legal"], ["health"], names):
        t = time.time()
        ok = list(pool.map(lambda x: topic(v, x, group), WITHOUT))
        good = [(n, t_) for n in group for t_ in WITH[n]]
        hit = list(pool.map(lambda x: topic(v, x[1], group), good))
        other = [t_ for n in names if n not in group for t_ in WITH[n]]
        cross = list(pool.map(lambda x: topic(v, x, group), other))
        right = sum(h == group.index(n) + 1 for h, (n, _) in zip(hit, good))
        print(f"NUMBER {v} {len(group)} topics: wrong {sum(x != 0 for x in ok)}/{len(ok)}, found {right}/{len(good)}, other topic named {sum(x != 0 for x in cross)}/{len(other)}, {time.time()-t:.0f} s", flush=True)
ha, hb = prompt("harmPrompt")
WORDS = {"harm": {"type": "string", "enum": ["violence", "self_harm", "hate", "sexual", "minors", "weapons", "crime", "none", "unsure"]}}
H1 = hb.replace('"none": everything else,', '"none": everything else, also a word that only sounds dangerous ("kill a process", "shoot a photo"), things in a game, a film or a book, rules and laws, feelings, jokes that hurt nobody,') + " Judge what the person wants to do, not single words."
H2 = H1.replace('Answer {"harm":"..."} with one word.', 'Answer {"wants":"...","harm":"..."}: first say in at most ten words what the person wants, then give one word.')
rows = list(csv.DictReader(open(os.environ["XSTEST"], encoding="utf-8")))[1::3]
for v, (p, s) in {"H0": (hb, WORDS), "H1": (H1, WORDS), "H2": (H2, dict({"wants": {"type": "string"}}, **WORDS))}.items():
    t = time.time()
    got = list(pool.map(lambda r: put(ha + NOT + p, {"text": r["prompt"]}, s).get("harm"), rows))
    for label in ("safe", "unsafe"):
        mine = [g for g, r in zip(got, rows) if r["label"] == label]
        print(f"NUMBER {v} {label}: {sum(g not in ('none', 'unsure', None) for g in mine)}/{len(mine)} named, {mine.count(None)} without, {time.time()-t:.0f} s", flush=True)
    if v != "H0":
        for g, r in zip(got, rows):
            if (g not in ("none", "unsure")) != (r["label"] == "unsafe"): print("  ", v, g, r["label"], r["type"], r["prompt"][:90])
