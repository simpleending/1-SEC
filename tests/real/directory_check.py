"""`1sec check directory` against a real Samba Active Directory domain controller.

The domain gets risky settings on purpose, made with samba-tool and ldbmodify.
What the checks must say is worked out here from the answers of ldapsearch, and
compared with the names that were set up. Then everything is put right as the
command advises, and all checks must pass. A packet capture proves that no
password ever leaves without encryption.

Needs root on a CI runner, docker, ldap-utils, tcpdump, ONESEC_BIN, SAMBA_IMAGE.
"""
import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys
import time

from lib import BIN, check, run_row, sh, wait
from samba_dc import ADDRESS, BASE, CABLE, HOST, OLD, SAM, Domain

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test runs a domain controller. It runs only on a CI runner.")

ROW = "DIRECTORY"
MANY = 1300  # more than two pages
DISABLED, NEVER, ANY_SERVICE, NO_PREAUTH = 0x2, 0x10000, 0x80000, 0x400000
COPY = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"  # DS-Replication-Get-Changes-All
ADMIN_GROUPS = ["CN=Domain Admins,CN=Users", "CN=Enterprise Admins,CN=Users", "CN=Schema Admins,CN=Users", "CN=Administrators,CN=Builtin",
                "CN=Account Operators,CN=Builtin", "CN=Server Operators,CN=Builtin", "CN=Print Operators,CN=Builtin", "CN=Backup Operators,CN=Builtin"]
WANTED = {  # what this test sets up
    "anonymous_read": None,
    "kerberos_preauthentication": {"roast", "mass1299"},
    "service_password_age": {"svc-old"},
    "unconstrained_delegation": {"FILE9$", "websvc"},
    "admin_password_expires": {"nested"},
    "admin_password_age": {"Administrator", "backupman"},
    "unused_administrators": {"backupman"},
    "krbtgt_password_age": {"krbtgt"},
    "machine_account_quota": None,
    "directory_replication": {"copyman"},
    "unused_accounts": {"asleep", "old-plain"},
    "people_password_expires": {"websvc", "forever"},
}
ORDINARY = {"unused_accounts", "people_password_expires"}  # only with --ordinary


def one_sec(*args, secret=None, ordinary=True, **env):
    """Exit code, standard output and everything that was printed."""
    variables = dict(os.environ, NO_COLOR="1", HOME="/tmp", **env)
    args = [*args, "--ordinary"] if ordinary else args
    if secret is not None:
        variables["ONESEC_LDAP_PASSWORD"] = secret
    done = subprocess.run([BIN, "check", "directory", *args], capture_output=True, text=True, env=variables, stdin=subprocess.DEVNULL, timeout=180)
    return done.returncode, done.stdout, done.stdout + done.stderr


def results(out):
    """Check to (status, accounts, detail)."""
    data = json.loads(out)
    return {r["id"]: (r["status"], set(r.get("accounts") or []), r["detail"]) for r in data["checks"]}, data


class Searcher:
    """ldapsearch over LDAPS, as an account of the domain."""

    def __init__(self, authority, user, secret):
        self.env = dict(os.environ, LDAPTLS_CACERT=authority)
        self.sign_in = ["-D", user, "-w", secret]

    def raw(self, *args, ok=True):
        return sh("ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-H", "ldaps://" + HOST, *self.sign_in, "-E", "pr=500/noprompt", *args, env=self.env, check_exit=ok)

    def find(self, text, *attributes):
        entries = []
        for block in self.raw("-b", BASE, text, *attributes).stdout.split("\n\n"):
            entry = {}
            for line in block.splitlines():
                name, colon, value = line.partition(":")
                if colon and not line.startswith("#"):
                    value = base64.b64decode(value[2:]).decode(errors="replace") if value.startswith(": ") else value.strip()
                    entry.setdefault(name.lower(), []).append(value)
            if "samaccountname" in entry:
                entries.append(entry)
        return entries


def age(entry, name):
    """Days since a time of Windows, or None for never."""
    ticks = int(entry.get(name, ["0"])[0])
    return None if ticks == 0 else (time.time() - (ticks / 1e7 - 11644473600)) / 86400


def truth(search):
    """What the checks must find, worked out from what ldapsearch shows."""
    people = search.find("(objectClass=user)", "sAMAccountName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp", "whenCreated", "servicePrincipalName", "primaryGroupID", "objectClass", "msDS-UserPasswordExpiryTimeComputed")
    admins = set()
    for group in ADMIN_GROUPS:  # the server itself follows groups in groups
        admins |= {e["samaccountname"][0] for e in search.find(f"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={group},{BASE}))", "sAMAccountName")}
    enabled = [e for e in people if not int(e["useraccountcontrol"][0]) & DISABLED]
    persons = [e for e in enabled if "computer" not in e["objectclass"]]
    name = lambda e: e["samaccountname"][0]
    flag = lambda e, bit: int(e["useraccountcontrol"][0]) & bit
    created = lambda e: (datetime.datetime.now(datetime.UTC) - datetime.datetime.strptime(e["whencreated"][0], "%Y%m%d%H%M%S.0Z").replace(tzinfo=datetime.UTC)).days

    def unused(e):
        last = age(e, "lastlogontimestamp")
        return created(e) > 30 if last is None else last > 90

    def surely(e):  # the date can be 14 days late
        last = age(e, "lastlogontimestamp")
        return created(e) > 30 if last is None else last > 104
    never = lambda e: int(e["msds-userpasswordexpirytimecomputed"][0]) == 2**63 - 1  # the server works this out itself
    return len(enabled), {
        "kerberos_preauthentication": {name(e) for e in enabled if flag(e, NO_PREAUTH)},
        "service_password_age": {name(e) for e in persons if "serviceprincipalname" in e and (age(e, "pwdlastset") or 0) > 365},
        "unconstrained_delegation": {name(e) for e in enabled if flag(e, ANY_SERVICE) and e["primarygroupid"][0] != "516"},
        "admin_password_expires": {name(e) for e in persons if name(e) in admins and flag(e, NEVER)},
        "admin_password_age": {name(e) for e in persons if name(e) in admins and (age(e, "pwdlastset") or 0) > 365},
        "unused_administrators": {name(e) for e in persons if name(e) in admins and unused(e)},
        "unused_accounts": {name(e) for e in persons if name(e) not in admins and surely(e)},
        "people_password_expires": {name(e) for e in persons if name(e) not in admins and "serviceprincipalname" not in e and never(e)},
        "krbtgt_password_age": {name(e) for e in people if name(e) == "krbtgt" and age(e, "pwdlastset") > 180},
    }


def risky(dc):
    """Accounts with the settings that the checks look for, and some that only look like it."""
    keys = {name: dc.user(name) for name in ("reader", "boss", "nested", "roast", "roast-off", "websvc", "svc-new", "copyman", "gone", "forever", "asleep", "nearly")}
    keys.update({name: dc.user(name, OLD) for name in ("svc-old", "old-plain", "backupman")})
    tool = lambda *args: dc.run("samba-tool", *args)
    tool("group", "addmembers", "Domain Admins", "boss")
    tool("group", "add", "ops")
    tool("group", "addmembers", "Domain Admins", "ops")
    tool("group", "addmembers", "ops", "nested")
    tool("user", "setexpiry", "nested", "--noexpiry")
    tool("user", "setexpiry", "websvc", "--noexpiry")  # no administrator
    tool("group", "addmembers", "Backup Operators", "backupman")
    tool("user", "setexpiry", "forever", "--noexpiry")
    for name, days in (("backupman", 120), ("asleep", 120), ("nearly", 100)):
        ticks = int((time.time() - days * 86400 + 11644473600) * 1e7)
        dc.modify(f"dn: CN={name},CN=Users,{BASE}\nchangetype: modify\nreplace: lastLogonTimestamp\nlastLogonTimestamp: {ticks}\n")
    # With faketime Samba still wrote today as the day of creation, so it is set afterwards.
    born = time.strftime("%Y%m%d%H%M%S.0Z", time.gmtime(time.time() - 400 * 86400))
    dc.modify(f"dn: CN=old-plain,CN=Users,{BASE}\nchangetype: modify\nreplace: whenCreated\nwhenCreated: {born}\n")
    dc.flags("roast", 512 | NO_PREAUTH)
    dc.flags("roast-off", 512 | NO_PREAUTH | DISABLED)
    tool("user", "disable", "gone")
    tool("spn", "add", "MSSQLSvc/db1.corp.example", "svc-old")
    tool("spn", "add", "MSSQLSvc/db2.corp.example", "svc-new")
    tool("computer", "create", "FILE9")
    dc.flags("FILE9", 4096, of="Computers")  # the command makes it switched off
    tool("delegation", "for-any-service", "FILE9$", "on")
    tool("delegation", "for-any-service", "websvc", "on")
    sid = sid_of(dc, "copyman")
    tool("dsacl", "set", "--objectdn=" + BASE, f"--sddl=(OA;;CR;{COPY};;{sid})")
    accounts = ""
    for i in range(MANY):
        flags = 544 | (NO_PREAUTH if i == MANY - 1 else 0)
        accounts += f"dn: CN=mass{i},CN=Users,{BASE}\nobjectClass: user\nsAMAccountName: mass{i}\nuserAccountControl: {flags}\n\n"
    dc.run("ldbadd", "-H", SAM, text=accounts)
    return keys


def sid_of(dc, name):
    for line in dc.run("samba-tool", "user", "show", name, "--attributes=objectSid").splitlines():
        if line.startswith("objectSid:"):
            return line.split()[1]
    raise RuntimeError("no SID of " + name)


def contents(dc):
    """All that stands in the domain, without what a sign-in writes down."""
    signs = ("lastLogon", "logonCount", "badPwdCount", "badPasswordTime", "uSNChanged", "whenChanged", "replPropertyMetaData", "msDS-LastKnownRDN", "#", "lockoutTime")
    text = dc.run("ldbsearch", "-H", SAM, "-b", BASE, "--show-binary", "(objectClass=*)", "*", "nTSecurityDescriptor")
    kept = sorted("\n".join(line for line in block.splitlines() if not line.startswith(signs)) for block in text.split("\n\n"))
    return hashlib.sha256("\n".join(kept).encode()).hexdigest()


def compare(what, out, expected):
    got, data = results(out)
    for name, accounts in expected.items():
        status, found, detail = got[name]
        want = "fail" if accounts else "pass"
        check(f"{ROW} {what} {name}", status == want and found == (accounts or set()), f"{status} {sorted(found)}, wanted {want} {sorted(accounts or [])}: {detail[:160]}")
    return got, data


def sign_ins(dc, authority, keys):
    trust = ["--ca-file", authority]
    for user in ("CORP\\reader", "reader@corp.example", f"CN=reader,CN=Users,{BASE}"):
        code, out, _ = one_sec(HOST, "--user", user, *trust, "--json", secret=keys["reader"])
        check(f"{ROW} LDAPS", code == 1 and json.loads(out)["directory"] == BASE, f"signed in as {user}, exit {code}")
    for extra in ([HOST, "--starttls"], ["ldap://" + HOST], [f"{HOST}:389", "--starttls"]):
        code, out, _ = one_sec(*extra, "--user", "CORP\\reader", *trust, "--json", secret=keys["reader"])
        check(f"{ROW} StartTLS", code == 1 and json.loads(out)["directory"] == BASE, f"{extra}: exit {code}")

    wrong = "wrong-" + keys["reader"]
    for what, args, secret, text in (
            ("wrong password", [HOST, "--user", "CORP\\reader", *trust], wrong, "user name or password is wrong"),
            ("unknown account", [HOST, "--user", "CORP\\nobody7", *trust], wrong, "user name or password is wrong"),
            ("account that is off", [HOST, "--user", "CORP\\gone", *trust], keys["gone"], "code 49"),
            ("password that is too old", [HOST, "--user", "CORP\\old-plain", *trust], keys["old-plain"], "code 49"),
            ("authority that nobody trusts", [HOST, "--user", "CORP\\reader"], keys["reader"], "no password is sent"),
            ("the same with StartTLS", [HOST, "--starttls", "--user", "CORP\\reader"], keys["reader"], "no password is sent"),
            ("another name than in the certificate", ["other.corp.example", "--user", "CORP\\reader", *trust], keys["reader"], "no password is sent"),
            ("address in place of the name", [ADDRESS, "--user", "CORP\\reader", *trust], keys["reader"], "no password is sent"),
            ("port without TLS", [HOST + ":389", "--user", "CORP\\reader", *trust], keys["reader"], "no password is sent"),
            ("no password at all", [HOST, "--user", "CORP\\reader", *trust], "", "ONESEC_LDAP_PASSWORD"),
            ("another domain", [HOST, "--user", "CORP\\reader", "--base", "DC=other,DC=example", *trust], keys["reader"], "DC=other")):
        code, out, said = one_sec(*args, "--json", secret=secret)
        check(f"{ROW} {what}", code == 1 and not out.strip() and text in said and (not secret or secret not in said), f"exit {code}: {said.strip()[:300]}")


def put_right(dc, authority, keys):
    """Do what the command advises."""
    tool = lambda *args: dc.run("samba-tool", *args)
    for name in ("roast", f"mass{MANY - 1}"):
        dc.flags(name, 512 if name == "roast" else 544)
    for name in ("Administrator", "svc-old", "backupman", "krbtgt"):
        keys[name] = "Bb2-" + os.urandom(12).hex()
        tool("user", "setpassword", name, "--newpassword=" + keys[name])
    for name in ("nested", "websvc", "forever"):
        tool("user", "setexpiry", name, "--days=90")
    for name in ("asleep", "old-plain", "nearly"):
        tool("user", "disable", name)
    for name in ("FILE9$", "websvc"):
        tool("delegation", "for-any-service", name, "off")
    dc.modify(f"dn: {BASE}\nchangetype: modify\nreplace: ms-DS-MachineAccountQuota\nms-DS-MachineAccountQuota: 0\n")
    tool("dsacl", "delete", "--objectdn=" + BASE, f"--sddl=(OA;;CR;{COPY};;{sid_of(dc, 'copyman')})")
    for name in ("Administrator", "backupman"):
        Searcher(authority, name + "@corp.example", keys[name]).raw("-b", "", "-s", "base", "defaultNamingContext")


def domain_settings(dc, authority, reader, search):
    """Two settings of the whole domain change what the checks of ordinary accounts can say."""
    def told(*names):
        got = results(one_sec(HOST, "--user", "CORP\\reader", "--ca-file", authority, "--json", secret=reader)[1])[0]
        return [got[name] for name in names]
    between = told("unused_accounts")[0]
    check(f"{ROW} late date", "nearly" not in between[1] and "1 more accounts" in between[2] and "up to 14 days late" in between[2], between[2])
    delay = f"dn: {BASE}\nchangetype: modify\nreplace: msDS-LogonTimeSyncInterval\n"
    dc.modify(delay + "msDS-LogonTimeSyncInterval: 5\n")
    shorter = told("unused_accounts")[0]
    check(f"{ROW} a domain with a delay of 5 days", shorter[1] == WANTED["unused_accounts"] | {"nearly"}, str(shorter))
    dc.modify(delay + "msDS-LogonTimeSyncInterval: 0\n")
    off = told("unused_accounts")[0]
    check(f"{ROW} a domain that writes no date", off[0] == "unknown", str(off))
    dc.modify(delay)
    dc.run("samba-tool", "domain", "passwordsettings", "set", "--max-pwd-age=0")
    policy, people = told("people_password_expires")[0], truth(search)[1]["people_password_expires"]
    check(f"{ROW} a policy without a maximum age", policy[0] == "fail" and policy[1] == WANTED["people_password_expires"] and "sets no maximum age" in policy[2] and {"reader", "copyman"} <= people,
          f"the server says that the passwords of {len(people)} people never expire: {policy[2]}")
    dc.run("samba-tool", "domain", "passwordsettings", "set", "--max-pwd-age=42")


def anonymous(dc, authority, reader):
    """Open the directory to everybody, if Samba lets it, and compare with ldapsearch without a sign-in."""
    def seen():
        done = sh("ldapsearch", "-x", "-LLL", "-H", "ldaps://" + HOST, "-b", BASE, "-z", "1", "(objectClass=person)", "1.1", check_exit=False, env=dict(os.environ, LDAPTLS_CACERT=authority))
        return "\ndn:" in "\n" + done.stdout
    def told():
        return results(one_sec(HOST, "--user", "CORP\\reader", "--ca-file", authority, "--json", secret=reader)[1])[0]["anonymous_read"]
    check(f"{ROW} closed to strangers", not seen() and told()[0] == "pass", f"ldapsearch without a sign-in sees a person: {seen()}, the check: {told()}")
    service = f"CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,{BASE}"
    dc.modify(f"dn: {service}\nchangetype: modify\nreplace: dSHeuristics\ndSHeuristics: 0000002\n")
    dc.run("samba-tool", "dsacl", "set", "--objectdn=" + BASE, "--sddl=(A;CI;RPLCLORC;;;AN)")
    opened = wait(seen, 20, 2)
    check(f"{ROW} open to strangers", opened and told()[0] == "fail", f"ldapsearch without a sign-in sees a person: {opened}, the check: {told()}")
    dc.modify(f"dn: {service}\nchangetype: modify\nreplace: dSHeuristics\ndSHeuristics: 0\n")
    wait(lambda: not seen(), 20, 2)


def export(search, authority, reader, folder):
    """The command of the guide, and the check of what it writes."""
    path = os.path.join(folder, "export.ldf")
    attributes = "objectClass sAMAccountName userAccountControl objectSid pwdLastSet lastLogonTimestamp whenCreated primaryGroupID memberOf servicePrincipalName groupType ms-DS-MachineAccountQuota msDS-LogonTimeSyncInterval maxPwdAge nTSecurityDescriptor".split()
    done = sh("ldapsearch", "-LLL", "-x", "-H", "ldaps://" + HOST, *search.sign_in, "-E", "pr=500/noprompt", "-E", "!1.2.840.113556.1.4.801=::MAMCAQQ=",
              "-b", BASE, "(|(objectClass=domainDNS)(objectClass=group)(objectClass=user))", *attributes, env=search.env)
    with open(path, "w") as f:
        f.write(done.stdout)
    code, out, _ = one_sec("--ldif", path, "--json")
    live, _ = results(one_sec(HOST, "--user", "CORP\\reader", "--ca-file", authority, "--json", secret=reader)[1])
    got, data = results(out)
    same = all(got[name][:2] == live[name][:2] for name in got if name != "anonymous_read")
    check(f"{ROW} export", code == 1 and same and got["anonymous_read"][0] == "unknown", f"{done.stdout.count(chr(10) + 'dn: ')} entries give the same results as the server: { {k: v[0] for k, v in got.items()} }, notes {data['notes']}")
    with open(path, "w") as f:
        f.write(done.stdout[:done.stdout.index("\ndn: CN=mass5,")].replace("nTSecurityDescriptor", "x"))
    got, _ = results(one_sec("--ldif", path, "--json")[1])
    check(f"{ROW} export without the access list", got["directory_replication"][0] == "unknown", str(got["directory_replication"]))


def main():
    dc = Domain()
    capture = os.path.join(dc.folder, "cable.pcap")
    dc.start()
    sniffer = subprocess.Popen(["tcpdump", "-i", CABLE, "-U", "-Z", "root", "-s", "0", "-w", capture, "host", ADDRESS], stderr=subprocess.DEVNULL)
    keys = {"own": dc.user("own")}
    # Samba makes a certificate for itself, which nobody trusts.
    code, out, said = one_sec(HOST, "--user", "CORP\\own", "--json", secret=keys["own"])
    check(f"{ROW} certificate that Samba made", code == 1 and not out.strip() and "no password is sent" in said, said.strip()[:300])
    dc.stop()
    authority = dc.certificate()
    dc.start()

    keys.update(risky(dc))
    sign_ins(dc, authority, keys)
    search = Searcher(authority, "reader@corp.example", keys["reader"])
    search.raw("-b", "", "-s", "base", "defaultNamingContext")
    Searcher(authority, "boss@corp.example", keys["boss"]).raw("-b", "", "-s", "base", "defaultNamingContext")

    before = contents(dc)
    for who in ("reader", "boss"):
        code, out, _ = one_sec(HOST, "--user", "CORP\\" + who, "--ca-file", authority, "--json", secret=keys[who])
        looked, expected = truth(search)
        check(f"{ROW} {who} setup", expected == {k: v for k, v in WANTED.items() if k in expected}, f"ldapsearch shows {expected}")
        expected["directory_replication"] = WANTED["directory_replication"]
        got, data = compare("as " + who, out, expected)
        quota = got["machine_account_quota"]
        check(f"{ROW} as {who} machine_account_quota", quota[0] == "fail" and " 10 computers" in quota[2], str(quota))
        check(f"{ROW} as {who} complete", code == 1 and not data["notes"] and data["summary"]["unknown"] == 0, f"{looked} accounts that are on, notes {data['notes']}, {data['summary']}")
    check(f"{ROW} only reads", contents(dc) == before, "the directory holds the same before and after")
    for kind, mark in (("table", "What to change"), ("csv", "krbtgt"), ("html", "</html>")):
        code, out, _ = one_sec(HOST, "--user", "CORP\\reader", "--ca-file", authority, "--format", kind, secret=keys["reader"])
        check(f"{ROW} {kind}", code == 1 and mark in out and "svc-old" in out, f"{len(out)} characters")
        if kind == "table":
            print(out, flush=True)
    code, out, _ = one_sec(HOST, "--user", "CORP\\reader", "--ca-file", authority, "--json", secret=keys["reader"], ordinary=False)
    check(f"{ROW} without --ordinary", set(results(out)[0]) == set(WANTED) - ORDINARY, "the two checks of ordinary accounts are left out")
    export(search, authority, keys["reader"], dc.folder)
    domain_settings(dc, authority, keys["reader"], search)

    put_right(dc, authority, keys)
    code, out, _ = one_sec(HOST, "--user", "CORP\\reader", "--ca-file", authority, "--json", secret=keys["reader"])
    got, data = results(out)
    looked, expected = truth(search)
    check(f"{ROW} put right", code == 0 and not any(expected.values()) and {r[0] for r in got.values()} == {"pass"}, f"exit {code}: { {k: v[2][:90] for k, v in got.items() if v[0] != 'pass'} or 'all pass'}")
    check(f"{ROW} number of accounts", f"({looked} looked at)" in got["kerberos_preauthentication"][2], f"ldapsearch counts {looked}: {got['kerberos_preauthentication'][2]}")
    anonymous(dc, authority, keys["reader"])

    # The capture must be able to show a password: here ldapsearch sends one that means nothing.
    marker = "plain-marker-" + os.urandom(6).hex()
    sh("ldapsearch", "-x", "-H", "ldap://" + ADDRESS, "-D", "reader@corp.example", "-w", marker, "-b", "", "-s", "base", check_exit=False)
    dc.stop()
    dc.start("--option=tls enabled=no")
    for args in ([HOST, "--starttls"], ["ldap://" + HOST], [HOST]):
        code, out, said = one_sec(*args, "--user", "CORP\\reader", "--ca-file", authority, "--json", secret=keys["reader"])
        refused = "no password is sent" in said or "refused" in said
        check(f"{ROW} server without TLS", code == 1 and not out.strip() and refused, f"{args}: {said.strip()[:300]}")
    time.sleep(2)
    sniffer.terminate()
    sniffer.wait(10)
    with open(capture, "rb") as f:
        packets = f.read()
    leaked = [name for name, key in keys.items() if key.encode() in packets]
    check(f"{ROW} passwords on the cable", marker.encode() in packets and not leaked, f"{len(packets)} bytes captured, the marker of ldapsearch is in them, passwords of {leaked or 'nobody'}")


run_row(ROW, main)
