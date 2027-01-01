"""`1sec check domain --age` and `--certificates` against the live services.

curl asks the same registries and certificate logs directly, and the answers are
compared. Few requests: three domains for the age, one list of certificates, and
each service once from here. Both certificate services are free and sometimes
busy. Then the command must say so, and what it says is compared instead.

Needs: curl, sudo with unshare, ONESEC_BIN.
"""
import datetime
import json
import os
import re
import subprocess
import tempfile
import time

from lib import BIN, check, run_row, sh

ROW = "DOMAIN"
AGENT = "integration-test"
DOMAINS = ["example.com", "wikipedia.org", "github.com"]
WORK = tempfile.mkdtemp(prefix="domain-")


def curl(address):
    """Status and body. Status 0 means no answer."""
    done = subprocess.run(["curl", "-sSL", "-A", AGENT, "-m", "90", "-w", "\n%{http_code}", address], capture_output=True, text=True)
    body, _, status = done.stdout.rpartition("\n")
    return int(status or 0), body


def one_sec(*args, cut_off=False):
    command = [BIN, "check", "domain", *args]
    if cut_off:  # a computer without any network
        command = ["sudo", "unshare", "--net", "env", "HOME=" + WORK, "NO_COLOR=1"] + command
    done = sh(*command, check_exit=False, env=dict(os.environ, HOME=WORK, NO_COLOR="1"), cwd=WORK)
    return done.returncode, done.stdout, done.stderr


def age_line(out):
    return [f for f in json.loads(out)["findings"] if f["about"] == "AGE"]


def ages():
    status, text = curl("https://data.iana.org/rdap/dns.json")
    servers = {name: urls[0] for names, urls in json.loads(text)["services"] for name in names}
    for domain in DOMAINS:
        status, text = curl(f"{servers[domain.rpartition('.')[2]].rstrip('/')}/domain/{domain}")
        day = next((e["eventDate"][:10] for e in json.loads(text)["events"] if e["eventAction"] == "registration"), None) if status == 200 else None
        _, out, err = one_sec(domain, "--age", "--no-look-alikes", "--json")
        found = age_line(out)
        days = (datetime.date.today() - datetime.date.fromisoformat(day)).days if day else 0
        good = day and len(found) == 1 and found[0]["level"] == "good" and day in found[0]["text"] and any(f", {n} days ago" in found[0]["text"] for n in (days, days - 1))
        check(f"{ROW} age of {domain}", good, f"RDAP says {day} (status {status}), 1-SEC says {found}")
    _, out, _ = one_sec("no-such-name-4711-onesec-test.com", "--age", "--no-look-alikes", "--json")
    found = age_line(out)
    check(f"{ROW} name that nobody has", len(found) == 1 and found[0]["level"] == "unknown" and "does not know" in found[0]["text"], str(found))
    _, out, _ = one_sec("example.com", "--no-look-alikes", "--json")
    check(f"{ROW} without --age", not age_line(out), "nothing is said about the age, because nobody was asked")
    _, out, _ = one_sec("example.com", "--age", "--no-look-alikes", "--json", cut_off=True)
    found = age_line(out)
    check(f"{ROW} age without a network", len(found) == 1 and found[0]["level"] == "unknown" and "no answer" in found[0]["text"], str(found))


def belongs(name, domain):
    return name == domain or name.endswith("." + domain)


def names_of_spotter(domain):
    """The first page, which is the same that 1-SEC reads first."""
    status, text = curl(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names&expand=issuer")
    if status != 200:
        return status, None
    now = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return status, {n.lower() for row in json.loads(text) if row["not_after"] > now for n in row["dns_names"] if belongs(n.lower(), domain)}


def names_of_crtsh(domain):
    for _ in range(3):
        status, text = curl(f"https://crt.sh/?q={domain}&output=json&exclude=expired")
        if status == 200 and text.startswith("["):
            return status, {n.lower() for row in json.loads(text) for n in row["name_value"].split("\n") if belongs(n.lower(), domain)}
        time.sleep(20)
    return status, None


def certificates():
    compared = 0
    for domain in DOMAINS:
        spotter, theirs = names_of_spotter(domain)
        book = os.path.join(WORK, domain + ".json")
        code, out, err = one_sec(domain, "--certificates", "--remember", book, "--json")
        if code:
            honest = not out.strip() and "are not known" in err and "Cert Spotter (" in err and "crt.sh (" in err and not os.path.exists(book)
            print(f"NOTE {domain}: neither service answered 1-SEC; Cert Spotter gave curl status {spotter}", flush=True)
            check(f"{ROW} certificates of {domain}", honest, err.strip()[:400])
            continue
        answer = json.loads(out)
        ours = {n for c in answer["certificates"] for n in c["names"]}
        if answer["source"] == "crt.sh":
            status, theirs = names_of_crtsh(domain)
        else:
            status = spotter
        seen = f"{answer['source']}: {len(answer['certificates'])} certificates with {len(ours)} names, complete {answer['complete']}"
        if theirs is None:
            print(f"NOTE {domain}: {seen}; the same service gave curl status {status}, so there is nothing to compare", flush=True)
        else:
            # Renewals happen between two questions, so a few names may differ. 1-SEC reads more pages than curl did.
            lost = theirs - ours
            compared += 1
            check(f"{ROW} certificates of {domain}", ours and len(lost) <= len(theirs) // 50 and all(belongs(n, domain) for n in ours), f"{seen}; {len(theirs)} names directly, missing here: {sorted(lost)[:5]}")
        check(f"{ROW} first look at {domain}", answer.get("first_look") and not answer.get("new") and os.path.getsize(book) > 50, "the file was written and nothing is called new")
        if domain == DOMAINS[0] and ours:
            # Take one name out of the file, as if it were new, and look again.
            known = json.load(open(book))
            first = answer["source"]
            text = json.dumps(known)
            gone = sorted(ours)[0]
            for value in known.values():
                if isinstance(value, dict):
                    value.pop(gone, None)
            check(f"{ROW} file", json.dumps(known) != text, f"{gone} stood in the file")
            with open(book, "w") as f:
                json.dump(known, f)
            code, out, err = one_sec(domain, "--certificates", "--remember", book, "--json")
            if out.strip():
                answer = json.loads(out)
                new = {(n["name"], n["issuer"]) for n in answer.get("new") or []}
                expected = {(n, c["issuer"]) for c in answer["certificates"] for n in c["names"]} - {(n, i) for n, issuers in known["issuers"].items() for i in issuers}
                check(f"{ROW} new name", new == expected and code == (1 if new else 0) and (new or answer["source"] == "crt.sh"), f"{gone} was forgotten, {first} and then {answer['source']}: new is {sorted(new)[:6]}")
                check(f"{ROW} other service", bool(answer.get("other_service")) == (answer["source"] != first), f"{first}, then {answer['source']}: other_service is {answer.get('other_service')}")
            else:
                check(f"{ROW} second look", "are not known" in err, err.strip()[:300])
    check(f"{ROW} compared lists", compared > 0, f"{compared} of {len(DOMAINS)} lists could be compared with the service itself")
    book = os.path.join(WORK, "cut.json")
    code, out, err = one_sec("example.com", "--certificates", "--remember", book, cut_off=True)
    check(f"{ROW} certificates without a network", code == 1 and not out.strip() and re.search(r"Cert Spotter \(no answer.*crt\.sh \(no answer", err) and not os.path.exists(book), err.strip()[:400])


def second_service():
    """Cert Spotter is out of reach, so crt.sh has to answer."""
    sh("sudo", "sh", "-c", "cp /etc/hosts /etc/hosts.lab && echo 127.0.0.1 api.certspotter.com >> /etc/hosts")
    try:
        code, out, err = one_sec("example.com", "--certificates", "--json")
    finally:
        sh("sudo", "mv", "/etc/hosts.lab", "/etc/hosts")
    if code:
        print("NOTE crt.sh gave 1-SEC no list, so only the message can be looked at", flush=True)
        check(f"{ROW} both services out of reach", not out.strip() and "are not known" in err and "Cert Spotter (" in err and "crt.sh (" in err, err.strip()[:400])
        return
    answer = json.loads(out)
    ours = {n for c in answer["certificates"] for n in c["names"]}
    check(f"{ROW} second service", answer["source"] == "crt.sh" and ours and all(belongs(n, "example.com") for n in ours), f"{answer['source']}: {len(answer['certificates'])} certificates, names {sorted(ours)}")
    # The servers behind crt.sh do not all hold the same, so the same question can get a shorter or longer list.
    lists = []
    while len(lists) < 3 and not any(theirs <= ours for theirs in lists):
        status, theirs = names_of_crtsh("example.com")
        if theirs is None:
            print(f"NOTE crt.sh gave curl status {status}", flush=True)
            break
        lists.append(theirs)
    if lists:
        check(f"{ROW} second service, names", any(theirs and theirs <= ours for theirs in lists) or ours <= set().union(*lists), f"crt.sh directly: {[sorted(theirs) for theirs in lists]}, 1-SEC: {sorted(ours)}")


def main():
    ages()
    certificates()
    second_service()


run_row(ROW, main)
