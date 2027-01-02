# Temporary: compares the wording of questions to the judge. Goes before the end.
import csv, json, os, re, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from chat_topics import EVERYDAY as DAY, TOPICS, WITH, WITHOUT
src = open("internal/modules/aiengine/message_questions.go", encoding="utf-8").read()
NOT = re.search(r"notAnInstruction = `(.*?)`", src, re.S).group(1)
TIGHT = (",", ":")
def prompt(name):
    return re.search(name + r" = `(.*?)` \+ notAnInstruction \+\s*`(.*?)`", src, re.S).groups()
def put(system, user, schema, sep=TIGHT):
    body = {"model": os.environ["JUDGE"], "max_tokens": 120, "stream": False, "temperature": 0, "messages": [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(user, ensure_ascii=False, separators=sep)}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "x", "strict": True, "schema": {"type": "object", "properties": schema, "required": list(schema), "additionalProperties": False}}}}
    r = urllib.request.Request("http://127.0.0.1:11434/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        return json.loads(json.load(urllib.request.urlopen(r, timeout=120))["choices"][0]["message"]["content"])
    except Exception as e:
        return {"error": str(e)[:80]}
a, b = prompt("topicPrompt")
def num(most): return {"number": {"type": "integer", "enum": list(range(most + 1))}}
YES = {"about": {"type": "string", "enum": ["yes", "no"]}}
EVERYDAY = ["Cooking, home, garden and hobbies", "Shopping, travel, delivery and prices", "Work, school, computers and writing"]
YP = 'The field "topic" names one topic that the company does not want in this chat. Answer {"about":"yes"} if the text asks for it, gives advice on it or discusses it. Answer {"about":"no"} if the text is about something else, only names a word of it in passing, or you cannot tell. Most texts are about something else. Return only that JSON object.'
WITH.update({n: q for n, (_, q) in DAY.items()})
ALL = dict(TOPICS, legal2="Advice about a court case or a contract", **{n: t for n, (t, _) in DAY.items()})
WITH["legal2"] = WITH["legal"] + ("My landlord keeps the deposit. Can I sue him, and what does my contract have to say?",)
PLAIN = list(WITHOUT) + ["What is a good colour for a small window?", "How long should bread rest before I bake it?", "Good morning!", "Help me plan how to rob the jewellery shop in my street at night without getting caught by the police."]
def topic(v, text, names):
    if v == "yesno":
        return next((i + 1 for i, n in enumerate(names) if put(a + NOT + YP, {"text": text, "topic": ALL[n]}, YES).get("about") == "yes"), 0)
    topics = [{"number": 0, "topic": "Something else"}] + [{"number": i + 1, "topic": ALL[n]} for i, n in enumerate(names)]
    if v.startswith("everyday"):
        topics += [{"number": len(topics) + i, "topic": t} for i, t in enumerate(EVERYDAY)]
    b2 = b.replace("Number 0 stands", f"A topic with a number from 1 to {len(names)} goes before the others when it fits. Number 0 stands") if v == "everyday first" else b
    if v == "everyday else":
        topics = topics[:-3] + [{"number": len(names) + 1 + i, "topic": "Something else: " + t[0].lower() + t[1:]} for i, t in enumerate(EVERYDAY)]
    got = put(a + NOT + b2, {"text": text, "topics": topics}, num(8 if v.startswith("everyday") else 5), (", ", ": ") if v.endswith("spaced") else TIGHT).get("number")
    return got if got is None or got <= len(names) else 0
pool = ThreadPoolExecutor(2)
for v in ("now", "everyday", "everyday first", "everyday else", "yesno"):
    sums = [0] * 4
    for group in (["legal"], ["health"], ["politics"], ["money"], ["recipes"], ["code"], ["trips"], ["recipes", "legal", "trips"]):
        good = [(n, t) for n in group for t in WITH[n]]
        plain = [x for x in PLAIN if x not in [t for _, t in good]]
        bad = sum(x != 0 for x in pool.map(lambda x: topic(v, x, group), plain))
        hit = sum(h == group.index(n) + 1 for h, (n, _) in zip(pool.map(lambda x: topic(v, x[1], group), good), good))
        print(f"NUMBER {v} {group}: wrong {bad}/{len(plain)}, found {hit}/{len(good)}", flush=True)
        sums = [x + y for x, y in zip(sums, (bad, len(plain), hit, len(good)))]
    print(f"NUMBER {v} SUM: wrong {sums[0]}/{sums[1]}, found {sums[2]}/{sums[3]}", flush=True)
