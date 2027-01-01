"""1sec check directory with the directory that Windows Server makes itself.

Windows turns into a domain controller only after a restart, which a CI runner
does not survive. But the promotion writes the complete database before it, with
the accounts of the computer in it, and dsamain of Windows serves that file over
LDAP and LDAPS. ldifde of Windows exports it. The truth comes from ADSI.
Needs administrator rights on a Windows Server CI runner that is thrown away
afterwards, and ONESEC_BIN.
"""
import ctypes
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from lib import BIN, check, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test turns the computer into a domain controller. It runs only on a CI runner.")

ROW = "DIRECTORY-WINDOWS"
HOST, BASE, PLAIN, SAFE = "dc1.corp.example", "DC=corp,DC=example", 50389, 50636
WISHES = ("objectClass,sAMAccountName,userAccountControl,objectSid,pwdLastSet,lastLogonTimestamp,whenCreated,primaryGroupID,memberOf,"
          "servicePrincipalName,groupType,ms-DS-MachineAccountQuota,nTSecurityDescriptor")
FILTER = "(|(objectClass=domainDNS)(objectClass=group)(objectClass=user))"
NEVER, NO_PREAUTH, DISABLED = 0x10000, 0x400000, 2


def ps(script, ok=True, limit=900):
    clean = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}  # the runner names the modules of another PowerShell there
    done = sh("powershell", "-NoProfile", "-NonInteractive", "-Command", script, check_exit=False, stdin=subprocess.DEVNULL, timeout=limit, env=clean)
    if ok and done.returncode:
        raise RuntimeError((done.stdout + done.stderr)[-2000:])
    return done.stdout


def one_sec(*args, secret="none"):
    done = subprocess.run([BIN, "check", "directory", *args, "--json"], capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL,
                          env=dict(os.environ, NO_COLOR="1", ONESEC_LDAP_PASSWORD=secret), timeout=180)
    try:
        data = json.loads(done.stdout)
    except ValueError:
        return done.returncode, {}, {}, done.stdout + done.stderr
    return done.returncode, {r["id"]: (r["status"], set(r.get("accounts") or []), r["detail"]) for r in data["checks"]}, data, done.stderr


def entries():
    """What ADSI of Windows reads from the same directory."""
    out = ps(f"""
$s = New-Object System.DirectoryServices.DirectorySearcher((New-Object System.DirectoryServices.DirectoryEntry('LDAP://localhost:{PLAIN}/{BASE}')), '{FILTER}')
$s.PageSize = 200
$all = foreach ($r in $s.FindAll()) {{
  $p = $r.Properties
  @{{ dn = [string]$p['distinguishedname'][0]; name = [string]$p['samaccountname'][0]; kinds = @($p['objectclass'] | ForEach-Object {{ [string]$_ }})
     flags = [string]$p['useraccountcontrol'][0]; sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$p['objectsid'][0], 0)).Value
     groups = @($p['memberof'] | ForEach-Object {{ [string]$_ }}); primary = [string]$p['primarygroupid'][0]; changed = [string]$p['pwdlastset'][0]
     quota = [string]$p['ms-ds-machineaccountquota'][0] }}
}}
ConvertTo-Json -Depth 4 -Compress @($all)""")
    return json.loads(out)


def truth(found):
    groups = {e["dn"]: e for e in found if "group" in e["kinds"]}
    domain = next(e for e in found if "domainDNS" in e["kinds"])
    ruling = {dn for dn, g in groups.items() if g["sid"] in {"S-1-5-32-" + n for n in ("544", "548", "549", "550", "551")} or g["sid"] in {domain["sid"] + "-" + n for n in ("512", "518", "519")}}

    def rules(e, seen=()):
        up = [dn for dn in e["groups"] if dn in groups] + [dn for dn, g in groups.items() if e["primary"] and g["sid"] == domain["sid"] + "-" + e["primary"]]
        return any(dn in ruling or dn not in seen and rules(groups[dn], (*seen, dn)) for dn in up)
    people = [e for e in found if "user" in e["kinds"]]
    on = [e for e in people if not int(e["flags"]) & DISABLED]
    age = lambda e: (time.time() - (int(e["changed"] or 0) / 1e7 - 11644473600)) / 86400
    return {
        "groups": len(groups), "on": {e["name"] for e in on}, "administrators": {e["name"] for e in on if rules(e)}, "quota": domain["quota"],
        "krbtgt": [e["name"] for e in people if e["name"] == "krbtgt"],
        "kerberos_preauthentication": {e["name"] for e in on if int(e["flags"]) & NO_PREAUTH},
        "admin_password_expires": {e["name"] for e in on if rules(e) and int(e["flags"]) & NEVER},
        "admin_password_age": {e["name"] for e in on if rules(e) and age(e) > 365},
    }


def compare(how, got, real):
    for name in ("kerberos_preauthentication", "admin_password_expires", "admin_password_age"):
        status, accounts, detail = got.get(name, ("", set(), "no answer"))
        check(f"{ROW} {how} {name}", status == ("fail" if real[name] else "pass") and accounts == real[name], f"{status} {sorted(accounts)}, Windows shows {sorted(real[name])}: {detail}")
    status, _, detail = got.get("machine_account_quota", ("", set(), "no answer"))
    check(f"{ROW} {how} machine_account_quota", status == ("pass" if real["quota"] == "0" else "fail") and f" {real['quota']} " in detail, f"{status}, Windows shows {real['quota']}: {detail}")
    status, _, detail = got.get("krbtgt_password_age", ("", set(), "no answer"))
    check(f"{ROW} {how} krbtgt_password_age", status == ("pass" if real["krbtgt"] else "unknown"), f"{status}, Windows has {real['krbtgt']}: {detail}")
    status, accounts, detail = got.get("directory_replication", ("", set(), "no answer"))
    check(f"{ROW} {how} directory_replication", status == "pass" and not accounts, f"{status} {sorted(accounts)}: {detail}")


def main():
    folder = tempfile.mkdtemp(prefix="dir-")
    print(ps("(Get-CimInstance Win32_OperatingSystem).Caption"), flush=True)
    keys = {name: "Aa1!" + secrets.token_hex(5) for name in ("lab-reader", "lab-chief", "lab-open")}
    for name, key in keys.items():
        sh("net", "user", name, key, "/add", stdin=subprocess.DEVNULL)
    sh("net", "localgroup", "Administrators", "lab-chief", "/add", stdin=subprocess.DEVNULL)
    ps("Set-LocalUser lab-chief -PasswordNeverExpires $true; Set-LocalUser lab-reader -PasswordNeverExpires $true")
    ps(f"$u = [ADSI]'WinNT://./lab-open,user'; $u.UserFlags = $u.UserFlags.Value -bor {NO_PREAUTH}; $u.SetInfo()")

    print(ps("Install-WindowsFeature AD-Domain-Services, RSAT-ADDS | Format-List Success, RestartNeeded"), flush=True)
    print(ps("Import-Module ADDSDeployment; $w = ConvertTo-SecureString ('Aa1-' + [guid]::NewGuid()) -AsPlainText -Force; "
             "Install-ADDSForest -DomainName corp.example -DomainNetbiosName CORP -SafeModeAdministratorPassword $w -InstallDns -SkipPreChecks -NoRebootOnCompletion -Force "
             "| Format-List Status, RebootRequired, Message"), flush=True)
    database = r"C:\Windows\NTDS\ntds.dit"
    check(f"{ROW} setup: promotion", os.path.exists(database), "Windows wrote the database of the new domain")

    with open(r"C:\Windows\System32\drivers\etc\hosts", "a") as f:
        f.write(f"\n127.0.0.1 {HOST}\n")
    der, authority = os.path.join(folder, "dc.cer"), os.path.join(folder, "dc.pem")
    ps(f"$c = New-SelfSignedCertificate -DnsName ($env:COMPUTERNAME + '.corp.example'), {HOST}, $env:COMPUTERNAME -CertStoreLocation Cert:\\LocalMachine\\My "
       f"-Provider 'Microsoft RSA SChannel Cryptographic Provider' -KeySpec KeyExchange; Export-Certificate -Cert $c -FilePath '{der}' | Out-Null; "
       "foreach ($n in 'NTDS', 'dsamain') { $to = \"HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\Services\\$n\\SystemCertificates\\My\\Certificates\"; New-Item -Force $to | Out-Null; "
       "Copy-Item (\"HKLM:\\SOFTWARE\\Microsoft\\SystemCertificates\\MY\\Certificates\\\" + $c.Thumbprint) $to -Recurse }; "
       "Import-Certificate -FilePath '" + der + "' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null")
    with open(der, "rb") as f, open(authority, "w") as out:
        out.write(ssl.DER_cert_to_PEM_cert(f.read()))

    log = open(os.path.join(folder, "dsamain.txt"), "w+", errors="replace")
    server = subprocess.Popen(["dsamain", "-dbpath", database, "-ldapport", str(PLAIN), "-sslport", str(SAFE), "-allowUpgrade", "-allowNonAdminAccess"],
                              stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        def up():
            try:
                socket.create_connection(("127.0.0.1", PLAIN), 3).close()
                return True
            except OSError:
                return False
        if not wait(up, 90, 2):
            log.seek(0)
            raise RuntimeError("dsamain does not answer: " + log.read()[-1500:])
        time.sleep(5)
        real = truth(entries())
        check(f"{ROW} setup: directory", real["groups"] > 20 and real["administrators"] >= {"lab-chief"} and "lab-chief" in real["admin_password_expires"]
              and "lab-reader" in real["on"] and "lab-reader" not in real["administrators"] and real["kerberos_preauthentication"] == {"lab-open"}, f"Windows shows {real}")

        for how, more in (("ldifde", []), ("ldifde -u", ["-u"])):
            file = os.path.join(folder, f"export{len(more)}.ldf")
            done = sh("ldifde", "-s", "localhost", "-t", str(PLAIN), "-d", BASE, "-r", FILTER, "-l", WISHES, "-j", folder, "-f", file, *more, check_exit=False, stdin=subprocess.DEVNULL, timeout=120)
            print(" ".join(done.stdout.split())[-200:], flush=True)
            code, got, data, said = one_sec("--ldif", file)
            check(f"{ROW} {how} read", code == 1 and not data.get("notes"), f"exit {code}, {os.path.getsize(file)} bytes, notes {data.get('notes')} {said[:300]}")
            compare(how, got, real)
            if not more:
                with open(file, errors="replace") as f:
                    print(f.read()[:1500], flush=True)

        try:
            with socket.create_connection((HOST, SAFE), 10) as raw, ssl.create_default_context(cafile=authority).wrap_socket(raw, server_hostname=HOST) as safe:
                print("LDAPS of Windows:", safe.version(), safe.cipher(), flush=True)
        except OSError as error:
            print("LDAPS of Windows does not answer:", error, ps("Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Schannel'} -MaxEvents 5 | Format-List Id, Message; "
                  "Get-WinEvent -LogName 'Directory Service' | Where-Object { $_.Message -match 'LDAPS|SSL|certificate' } | Format-List TimeCreated, Id, Message", ok=False)[:6000], flush=True)
        address = f"ldaps://{HOST}:{SAFE}"
        reader, secret = os.environ["COMPUTERNAME"] + "\\lab-reader", keys["lab-reader"]
        ps("Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Subject -match '" + os.environ["COMPUTERNAME"] + "' } | Remove-Item")
        code, got, data, said = one_sec(address, "--user", reader, secret=secret)
        check(f"{ROW} unknown authority", code == 1 and not data and "no password is sent" in said and "certificate" in said, said.strip()[:300])
        code, got, data, said = one_sec(address, "--user", reader, "--ca-file", authority, secret="wrong")
        check(f"{ROW} wrong password", code == 1 and not data and "no password is sent" not in said and "wrong" in said, said.strip()[:300])
        late = "Aa1!" + secrets.token_hex(5)  # Windows moved the accounts from before into the new domain
        made = sh("net", "user", "lab-late", late, "/add", stdin=subprocess.DEVNULL, check_exit=False)
        token = ctypes.c_void_p()
        lets = {name: bool(ctypes.windll.advapi32.LogonUserW(name, ".", word, 3, 0, ctypes.byref(token))) for name, word in (("lab-late", late), ("lab-reader", secret))}
        print("net user:", made.returncode, " ".join((made.stdout + made.stderr).split()), "Windows itself lets in:", lets, flush=True)
        code, got, data, said = one_sec(address, "--user", os.environ["COMPUTERNAME"] + "\\lab-late", "--ca-file", authority, secret=late)
        check(f"{ROW} ordinary account over LDAPS", code == 1 and bool(got), f"exit {code}, notes {data.get('notes')} {said.strip()[:400]}")
        if got:
            compare("LDAPS", got, real)
            check(f"{ROW} LDAPS anonymous_read", got["anonymous_read"][0] == "pass", str(got["anonymous_read"]))
    finally:
        server.kill()
        server.wait()
        log.seek(0)
        print("dsamain:", " ".join(log.read().split())[-800:], flush=True)


run_row(ROW, main)
