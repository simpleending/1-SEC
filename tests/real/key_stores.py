"""1sec check crypto against key stores that the usual programs made.

Usage: key_stores.py java | windows

java     Stores of keytool (JKS, JCEKS, PKCS#12) and of openssl, in old and new forms, and
         the cacerts of each JDK of the runner. keytool and openssl list what is in them.
windows  Files of Export-PfxCertificate and the certificate stores of Windows.
         PowerShell lists them.

Each store is checked on its own, because 1-SEC names a certificate once in a run.
Needs: openssl, ONESEC_BIN, and for java the JDKs in JAVA_HOME_<version>_X64.
"""
import json
import os
import re
import secrets
import sys
import tempfile

from lib import BIN, check, run_row, sh

WORK = tempfile.mkdtemp(prefix="stores-")
WORD = secrets.token_hex(8)
# Its list of trusted issuers is a PKCS#12 file. Those of the runner are JKS files.
OPENJDK = ("https://download.java.net/java/GA/jdk21.0.2/f2283984656d49d69e91c558476027ac/13/GPL/openjdk-21.0.2_linux-x64_bin.tar.gz", "a2def047a73941e01a73739f92755f86b895811afb1f91243db214cff5bdac3f")


def look(*paths):
    done = sh(BIN, "check", "crypto", *paths, "--json", check_exit=False)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"1sec check crypto exited {done.returncode}: {done.stderr[-500:]}")
    r = json.loads(done.stdout)["reports"][0]
    # A check that fails is listed once for each certificate.
    checks = {}
    for c in r["checks"]:
        one = checks.setdefault(c["id"], dict(c, detail=""))
        one["detail"] += c["detail"] + "; "
        one["status"] = max(one["status"], c["status"], key=["pass", "unknown", "fail"].index)
    roots = int(re.search(r"(\d+) trusted root", checks["files-read"]["detail"])[1])
    return {
        "certs": {c["sha256"].lower().replace(":", "") for c in r.get("certificates") or []}, "roots": roots, "checks": checks, "all": r.get("certificates") or [],
        "locked": sum(k.get("count", 1) for k in r.get("keys") or [] if k.get("locked") == "yes"), "open": [k for k in r.get("keys") or [] if k["kind"] == "private" and k.get("locked") == "no"],
    }


def store_row(row, what, path, certs, locked, unlocked=0, missed=""):
    """missed is a part of the reason why 1-SEC does not read all of it, or nothing."""
    r = look(path)
    about = r["checks"].get("key-stores", {"status": "nothing", "detail": ""})
    whole = about["status"] == ("unknown" if missed else "pass") and missed in about["detail"]
    check(row, r["certs"] == certs and (r["locked"], len(r["open"])) == (locked, unlocked) and whole,
          f"{what}: {len(r['certs'])} certificates of {len(certs)} that are readable, {r['locked']} locked keys of {locked}, {len(r['open'])} open keys of {unlocked}; {about['status']}: {about['detail'][:230]}")


def keytool(version, *args, ok=True):
    return sh(os.path.join(os.environ[f"JAVA_HOME_{version}_X64"], "bin", "keytool"), *args, check_exit=ok, env=dict(os.environ, LC_ALL="C"))


def java_list(version, path, password=WORD):
    """The SHA-256 of each certificate and the count of entries with a key, as keytool prints them."""
    text = keytool(version, "-list", "-v", *(["-storetype", "JCEKS"] if path.endswith(".jceks") else []), "-keystore", path, "-storepass", password).stdout
    sums = {x.replace(":", "").lower() for x in re.findall(r"SHA256: ([0-9A-F:]{95})", text)}
    return sums, len(re.findall(r"Entry type: (?:PrivateKey|SecretKey)Entry", text)), text


def java(row):
    at = lambda name: os.path.join(WORK, name)
    config = at("ca.cnf")
    with open(config, "w") as f:
        f.write("[ca]\nbasicConstraints=critical,CA:true\n[leaf]\nbasicConstraints=CA:false\n")

    def issue(name, *key, days="90", digest="-sha256"):
        sh("openssl", "req", "-new", "-nodes", "-newkey", *key, "-keyout", at(name + ".key"), "-out", at(name + ".csr"), "-subj", f"/CN=onesec-ci-{name}")
        sh("openssl", "x509", "-req", "-in", at(name + ".csr"), "-CA", at("ca.crt"), "-CAkey", at("ca.key"), "-CAcreateserial", "-days", days, digest, "-extfile", config, "-extensions", "leaf", "-out", at(name + ".crt"))
    sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:3072", "-keyout", at("ca.key"), "-out", at("ca.crt"), "-days", "900", "-subj", "/CN=onesec-ci-ca")
    issue("rsa", "rsa:2048")
    issue("ec", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
    issue("weak", "rsa:1024", digest="-sha1")
    issue("soon", "rsa:2048", days="5")
    sums = {name: sh("openssl", "x509", "-in", at(name + ".crt"), "-noout", "-fingerprint", "-sha256").stdout.split("=")[1].strip().replace(":", "").lower() for name in ("ca", "rsa", "ec", "weak", "soon")}

    p12 = ["openssl", "pkcs12", "-export", "-in", at("rsa.crt"), "-inkey", at("rsa.key"), "-certfile", at("ca.crt"), "-name", "site", "-passout", "pass:" + WORD]
    sh(*p12, "-out", at("new.p12"))
    sh(*p12, "-legacy", "-out", at("old.p12"))
    sh(*p12, "-certpbe", "NONE", "-out", at("open-certificates.p12"))
    sh(*p12, "-certpbe", "NONE", "-keypbe", "NONE", "-nomac", "-out", at("all-open.pfx"))

    # JKS and JCEKS of an old and a new JDK, with a key, its chain and trusted certificates.
    for version in (8, 17):
        for form in ("JKS", "JCEKS"):
            path = at(f"jdk{version}.{form.lower()}")
            keytool(version, "-importkeystore", "-noprompt", "-srckeystore", at("old.p12"), "-srcstoretype", "PKCS12", "-srcstorepass", WORD, "-destkeystore", path, "-deststoretype", form, "-deststorepass", WORD, "-destkeypass", WORD)
            keytool(version, "-genkeypair", "-alias", "own", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=onesec-ci-own", "-validity", "90", "-keystore", path, "-storetype", form, "-storepass", WORD, "-keypass", WORD)
            # One that began long ago and ends in some days. A short certificate that is new is fine.
            keytool(version, "-genkeypair", "-alias", "ending", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=onesec-ci-ending", "-startdate", "-85d", "-validity", "90", "-keystore", path, "-storetype", form, "-storepass", WORD, "-keypass", WORD)
            for name in ("ec", "weak", "soon"):
                keytool(version, "-importcert", "-noprompt", "-alias", name, "-file", at(name + ".crt"), "-keystore", path, "-storetype", form, "-storepass", WORD)
            want, keys, text = java_list(version, path)
            check(row, {sums[n] for n in sums} < want and keys == 3 and form in text.upper(), f"keytool {version} {form}: {len(want)} certificates, {keys} keys")
            store_row(row, f"{form} of keytool {version}", path, want, keys)
            r = look(path)
            faults = {n: r["checks"][n]["status"] for n in ("cert-dates", "cert-key", "cert-signature")}
            check(row, set(faults.values()) == {"fail"} and "onesec-ci-ending" in r["checks"]["cert-dates"]["detail"] and "onesec-ci-soon" not in r["checks"]["cert-dates"]["detail"], f"{form} of keytool {version}: the certificate that ends in some days and the weak one are found: {faults}")
            no = keytool(version, "-list", "-keystore", path, "-storepass", "not-" + WORD, ok=False)
            check(row, no.returncode != 0 and WORD not in json.dumps(r["checks"]), f"{form} of keytool {version}: keytool refuses a wrong password ({no.stdout.strip()[-80:]}), 1-SEC needs none")

    # A secret key hides what stands behind it.
    secret = at("secret.jceks")
    keytool(17, "-genseckey", "-alias", "aes", "-keyalg", "AES", "-keysize", "256", "-keystore", secret, "-storetype", "JCEKS", "-storepass", WORD, "-keypass", WORD)
    store_row(row, "JCEKS with one secret key", secret, set(), 1)
    for name in ("rsa", "ec", "ca"):
        keytool(17, "-importcert", "-noprompt", "-alias", name, "-file", at(name + ".crt"), "-keystore", secret, "-storetype", "JCEKS", "-storepass", WORD)
    want, keys, _ = java_list(17, secret)
    r = look(secret)
    about = r["checks"]["key-stores"]
    behind = int((re.search(r"(\d+) entries stand behind", about["detail"]) or [0, 0])[1])
    check(row, r["certs"] <= want and len(r["certs"]) + behind == len(want) and r["locked"] == keys and about["status"] == ("unknown" if behind else "pass"),
          f"JCEKS with a secret key among {len(want)} certificates: {len(r['certs'])} read, {behind} named as not read: {about['detail'][:200]}")

    # PKCS#12: what openssl calls encrypted is not read, and 1-SEC says so.
    both = {sums["rsa"], sums["ca"]}
    for name, certs, locked, unlocked, missed in [("new.p12", set(), 1, 0, "needs a password"), ("old.p12", set(), 1, 0, "needs a password"), ("open-certificates.p12", both, 1, 0, ""), ("all-open.pfx", both, 0, 1, "")]:
        info = sh("openssl", "pkcs12", "-in", at(name), "-info", "-nokeys", "-passin", "pass:" + WORD, *(["-legacy"] if name == "old.p12" else []), check_exit=False)
        hidden = "PKCS7 Encrypted data" in info.stderr + info.stdout
        check(row, info.returncode == 0 and hidden == bool(missed), f"openssl: {name}: {re.findall('(?:PKCS7|Shrouded|Key bag|MAC:)[^\\n]*', info.stderr)}")
        store_row(row, f"openssl {name}", at(name), certs, locked, unlocked, missed)
    for version in (8, 21, 25):
        path = at(f"jdk{version}.p12")
        keytool(version, "-genkeypair", "-alias", "own", "-keyalg", "EC", "-dname", "CN=onesec-ci-own", "-validity", "90", "-keystore", path, "-storetype", "PKCS12", "-storepass", WORD)
        keytool(version, "-importcert", "-noprompt", "-alias", "ca", "-file", at("ca.crt"), "-keystore", path, "-storetype", "PKCS12", "-storepass", WORD)
        want, keys, _ = java_list(version, path)
        check(row, len(want) == 2 and keys == 1, f"keytool {version} PKCS12: {len(want)} certificates, {keys} key")
        store_row(row, f"PKCS#12 of keytool {version}", path, set(), keys, 0, "needs a password")
    path = at("no-password.p12")
    keytool(21, "-importcert", "-noprompt", "-alias", "ca", "-file", at("ca.crt"), "-keystore", path, "-storetype", "PKCS12", "-storepass", WORD,
            "-J-Dkeystore.pkcs12.certProtectionAlgorithm=NONE", "-J-Dkeystore.pkcs12.macAlgorithm=NONE")
    store_row(row, "PKCS#12 of keytool 21 without a password", path, {sums["ca"]}, 0)

    # The trusted issuers that each JDK brings.
    forms, places = set(), {}
    for version in (8, 11, 17, 21, 25):
        places[f"JDK {version}"] = os.path.join(os.environ[f"JAVA_HOME_{version}_X64"], *(["jre"] if version == 8 else []), "lib", "security", "cacerts")
    sh("bash", os.path.join(os.path.dirname(os.path.abspath(__file__)), "get.sh"), *OPENJDK, at("jdk.tar.gz"))
    sh("tar", "-xzf", at("jdk.tar.gz"), "-C", WORK, "jdk-21.0.2/lib/security/cacerts")
    places["OpenJDK 21.0.2"] = at("jdk-21.0.2/lib/security/cacerts")
    for version, path in places.items():
        path = os.path.realpath(path)
        want, keys, text = java_list(21, path, "changeit")
        with open(path, "rb") as f:
            forms.add(f.read(4) == bytes.fromhex("feedfeed"))
        r = look(path)
        check(row, len(want) > 50 and r["roots"] + len(r["certs"]) == len(want) and r["certs"] <= want and r["checks"]["key-stores"]["status"] == "pass" and keys == r["locked"] == 0,
              f"cacerts of {version} ({os.path.getsize(path)} bytes): keytool lists {len(want)}, 1-SEC read {r['roots']} trusted issuers and {len(r['certs'])} others: {r['checks']['key-stores']['detail']}")
    print(f"cacerts as JKS and as PKCS#12: {sorted(forms)}", flush=True)
    check(row, forms == {True, False}, "both forms of cacerts were read")

    # Damaged files are named, and no part of them is a pass.
    def cut(source, name, size):
        with open(at(source), "rb") as f:
            data = f.read()
        with open(at(name), "wb") as f:
            f.write(data[:int(len(data) * size)])
        return at(name)
    for source, size in [("jdk17.jks", 0.5), ("jdk17.jks", 0.98), ("jdk17.jceks", 0.3), ("new.p12", 0.5), ("all-open.pfx", 0.9)]:
        path = cut(source, f"cut-{int(size * 100)}-{source}", size)
        tool = keytool(21, "-list", "-keystore", path, "-storepass", WORD, ok=False)
        r = look(path)
        about = r["checks"].get("key-stores", {"status": "nothing", "detail": ""})
        check(row, tool.returncode != 0 and about["status"] == "unknown" and os.path.basename(path) in about["detail"], f"{source} cut to {size:.0%}: keytool exits {tool.returncode}; {about['status']}: {about['detail'][:200]}")
    with open(at("noise.jks"), "wb") as f:
        f.write(secrets.token_bytes(3000))
    open(at("empty.p12"), "wb").close()
    for name in ("noise.jks", "empty.p12"):
        about = look(at(name))["checks"].get("key-stores", {"status": "nothing", "detail": ""})
        check(row, about["status"] == "unknown" and name in about["detail"], f"{name}: {about['status']}: {about['detail'][:160]}")


def shell(script):
    return sh("powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " + script).stdout


def windows(row):
    made = json.loads(shell(r"""
$me = 'Cert:\CurrentUser\My'; $pc = 'Cert:\LocalMachine\My'
$a = New-SelfSignedCertificate -Subject 'CN=onesec-ci-user' -CertStoreLocation $me -KeyExportPolicy Exportable
$b = New-SelfSignedCertificate -Subject 'CN=onesec-ci-computer' -CertStoreLocation $pc -KeyAlgorithm ECDSA_nistP256 -CurveExport CurveName
$c = New-SelfSignedCertificate -Subject 'CN=onesec-ci-over' -CertStoreLocation $pc -NotBefore (Get-Date).AddDays(-90) -NotAfter (Get-Date).AddDays(-3)
$d = New-SelfSignedCertificate -Subject 'CN=onesec-ci-weak' -CertStoreLocation $me -KeyAlgorithm RSA -KeyLength 1024 -HashAlgorithm SHA1
$e = New-SelfSignedCertificate -Subject 'CN=onesec-ci-web' -CertStoreLocation $pc
Export-Certificate -Cert $e -FilePath WORK\web.cer | Out-Null
Remove-Item -Path ($pc + '\' + $e.Thumbprint)
certutil -addstore WebHosting WORK\web.cer | Out-Null
$word = ConvertTo-SecureString 'WORD' -AsPlainText -Force
Export-PfxCertificate -Cert $a -FilePath WORK\plain.pfx -Password $word | Out-Null
Export-PfxCertificate -Cert $a -FilePath WORK\aes.pfx -Password $word -CryptoAlgorithmOption AES256_SHA256 | Out-Null
Export-PfxCertificate -Cert $a -FilePath WORK\des.pfx -Password $word -CryptoAlgorithmOption TripleDES_SHA1 | Out-Null
[IO.File]::WriteAllBytes('WORK\none.pfx', $a.Export('Pfx'))
$out = foreach ($p in 'Cert:\LocalMachine\My','Cert:\CurrentUser\My','Cert:\LocalMachine\WebHosting') { if (Test-Path $p) { Get-ChildItem $p | ForEach-Object {
  @{ store = $p.Substring(6); thumbprint = $_.Thumbprint.ToLower(); subject = $_.Subject; end = $_.NotAfter.ToUniversalTime().ToString('s') } } } }
ConvertTo-Json @($out)
""".replace("WORK", WORK).replace("WORD", WORD)))
    want = {(c["store"], c["thumbprint"]) for c in made}
    r = look()
    mine = {tuple(m.groups()) for c in r["all"] if (m := re.match(r"Windows certificate store (\S+), thumbprint ([0-9a-f]{40})$", c["where"]))}
    check(row, {c["subject"] for c in made} >= {f"CN=onesec-ci-{n}" for n in ("user", "computer", "over", "weak", "web")} and mine == want,
          f"Windows stores: PowerShell lists {len(want)} certificates in {sorted({s for s, _ in want})}, 1-SEC {len(mine)}; only one of both: {sorted(mine ^ want)[:6]}")
    ends = {c["thumbprint"]: c["end"] for c in made}
    same = [c["where"] for c in r["all"] if (t := c["where"][-40:]) in ends and c["not_after"][:19] != ends[t]]
    check(row, not same, f"Windows stores: the last day of each is the same; other: {same[:3]}")
    found = json.dumps(list(r["checks"].values()))
    by_name = {c["subject"][3:]: c["thumbprint"] for c in made}
    check(row, by_name["onesec-ci-over"] in json.dumps(r["checks"]["cert-dates"]) and by_name["onesec-ci-weak"] in found, f"Windows stores: {r['checks']['cert-dates']['detail'][:180]}; {r['checks']['cert-key']['detail'][:180]}")
    check(row, "Root" not in json.dumps(sorted({c["where"].split(",")[0] for c in r["all"]})), f"Windows stores: the lists of trusted issuers are left out: {sorted({c['where'].split(',')[0] for c in r['all']})}")
    for name in ("plain.pfx", "aes.pfx", "des.pfx", "none.pfx"):
        path = os.path.join(WORK, name)
        for legacy in ([], ["-legacy"]):
            info = sh("openssl", "pkcs12", "-in", path, "-info", "-nokeys", "-passin", "pass:" + ("" if name == "none.pfx" else WORD), *legacy, check_exit=False)
            if info.returncode == 0:
                break
        text = info.stderr + info.stdout
        hidden = "PKCS7 Encrypted data" in text
        check(row, info.returncode == 0, f"openssl: {name}: {re.findall('(?:PKCS7|Shrouded|Key [Bb]ag|MAC:)[^\\n\\r]*', text) or text[-200:]}")
        store_row(row, f"Export of Windows {name}", path, set() if hidden else {sh("openssl", "x509", "-noout", "-fingerprint", "-sha256", input=text[text.index("-----BEGIN"):]).stdout.split("=")[1].strip().replace(":", "").lower()},
                  1 if "Shrouded" in text else 0, 0 if "Shrouded" in text else 1, "needs a password" if hidden else "")


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("stores-" + part, lambda: {"java": java, "windows": windows}[part]("stores-" + part))
