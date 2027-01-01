"""1sec check services against database and web servers that run.

Usage: services.py postgres | mysql | mariadb | redis | mongodb | nginx | apache | live

Each server comes from a distribution or from an official image and runs in a
container. The settings are those of the package, a careless change and a careful
one. The running server says what is true: its own view of its settings, and what a
client can do on the same computer and from another one. Then the files of the
container are written out and 1-SEC reads them with --root. live does the same once
with the servers of this runner and the real /.

Needs: docker, sudo, curl, openssl, ONESEC_BIN. live changes the runner.
"""
import concurrent.futures
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import traceback

from lib import BIN, check, run_row, sh, wait

WORK = tempfile.mkdtemp(prefix="services-")
NET = "onesec-services"
WORD = secrets.token_hex(12)  # the password of every server here
MONGO_KEY = ("https://pgp.mongodb.com/server-8.0.asc", "8c467ea138207ee8d0cbbce3e005c82c73c81b3263e7909bdc36b9a1feff14f6")

DEBIAN12 = "debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6"
DEBIAN13 = "debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c"
UBUNTU22 = "ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f"
UBUNTU24 = "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
ROCKY8 = "rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6"
ROCKY9 = "rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4"
ROCKY10 = "rockylinux/rockylinux:10@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8"

APT = "export DEBIAN_FRONTEND=noninteractive; apt-get update -q; apt-get install -qy --no-install-recommends openssl "
DNF = "dnf install -qy --setopt=install_weak_deps=False openssl procps-ng "


class Box:
    """One container. Another one of the same image is the other computer."""

    def __init__(self, image, command=("sleep", "infinity"), env=(), options=()):
        self.name = "svc-" + secrets.token_hex(4)
        sh("docker", "run", "-d", "--init", "--cap-add", "SYS_NICE", "--name", self.name, "--network", NET, *options, *(x for e in env for x in ("-e", e)), image, *command)

    def sh(self, script, user="root", ok=True, background=False):
        return sh("docker", "exec", "-u", user, "-e", "W=" + WORD, "-e", "MYSQL_PWD=" + WORD, *(["-d"] if background else []), self.name, "sh", "-ec", script, check_exit=ok, timeout=900)

    def says(self, script, user="root"):
        """Everything that a command prints, also when it fails."""
        done = self.sh(script, user, ok=False)
        return (done.stdout + done.stderr).strip()

    @property
    def address(self):
        return sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", self.name).stdout.strip()

    def files(self):
        """The file system as docker writes it out, with the volumes, which it leaves out."""
        folder = tempfile.mkdtemp(dir=WORK)
        subprocess.run(f"docker export {self.name} | sudo tar -x -C {folder} --exclude=dev --exclude=proc --exclude=sys", shell=True, check=True)
        for mount in json.loads(sh("docker", "inspect", "-f", "{{json .Mounts}}", self.name).stdout):
            there = folder + mount["Destination"]
            sh("sudo", "mkdir", "-p", there)
            sh("sudo", "docker", "cp", "-a", f"{self.name}:{mount['Destination']}/.", there)
        return folder

    def saved(self):
        """The same box as an image, for the next ones."""
        image = "onesec-" + self.name
        sh("docker", "commit", self.name, image)
        self.remove()
        return image

    def restart(self):
        sh("docker", "restart", self.name)

    def remove(self):
        sh("docker", "rm", "-f", "-v", self.name, check_exit=False)


class Live(Box):
    """This runner itself."""

    def __init__(self):
        self.name = "live"

    def sh(self, script, user="root", ok=True, background=False):
        return sh("sudo", "-u", user, "W=" + WORD, "MYSQL_PWD=root", "sh", "-ec", script, check_exit=ok, timeout=900, cwd="/")

    @property
    def address(self):
        return sh("docker", "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", NET).stdout.strip()

    def files(self):
        return "/"


def read(folder):
    done = sh("sudo", BIN, "check", "services", "--root", folder, "--json", check_exit=False)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"1sec check services exited {done.returncode}: {done.stderr[-600:]}")
    report = json.loads(done.stdout)
    fails = [c for c in report["checks"] if c["status"] == "fail"]
    if (done.returncode == 1) != bool(fails):
        raise RuntimeError(f"exit code {done.returncode} with {len(fails)} failed checks")
    return report


def compare(row, what, box, truth, service):
    """truth gives for each check the state that follows from the running server, and why."""
    folder = box.files()
    report = read(folder)
    mine = {}
    for c in report["checks"]:
        if c["service"] == service or not isinstance(box, Live):
            mine.setdefault(c["id"], []).append(c)
    for name, (state, why) in truth.items():
        got = mine.pop(name, [])
        text = "; ".join(f"{c['status']} ({c['file']}: {c['detail'][:170]})" for c in got) or "nothing"
        check(row, [c["status"] for c in got] == [state], f"{what}: {name}: the server: {why}, so {state}. 1-SEC: {text}")
    check(row, not mine, f"{what}: no other checks: {sorted(mine)}")
    if folder != "/":
        sh("sudo", "rm", "-rf", folder)


def state(bad):
    return "fail" if bad else "pass"


def certificate():
    """server.crt, server.key and both in one file, for every server here."""
    folder = os.path.join(WORK, "tls")
    os.makedirs(folder)
    sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", f"{folder}/server.key", "-out", f"{folder}/server.crt", "-days", "30", "-subj", "/CN=onesec-ci", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost")
    with open(f"{folder}/both.pem", "w") as f:
        for name in ("server.key", "server.crt"):
            with open(f"{folder}/{name}") as part:
                f.write(part.read())
    return folder


def give_certificate(box, owner):
    sh("docker", "cp", os.path.join(WORK, "tls"), f"{box.name}:/tls")
    box.sh(f"chown -R {owner} /tls; chmod 700 /tls; chmod 600 /tls/*")


class Kit:
    """One server as one package or image brings it."""

    def __init__(self, what, image, install="", start="", stop="", env=(), **more):
        self.what, self.image, self.install, self.start_text, self.stop_text, self.env, self.more = what, image, install, start, stop, env, more
        self.own = not install  # an official image with a start command of its own

    def prepare(self):
        if self.install:
            box = Box(self.image)
            box.sh(self.install)
            self.image = box.saved()

    def new(self):
        return Box(self.image, command=(), env=self.env) if self.own else Box(self.image)

    def other(self):
        return Box(self.image, command=("infinity",), options=("--entrypoint", "sleep"))

    def start(self, box, ready):
        if not self.own:
            box.sh(self.start_text, background=True)
        if not wait(lambda: ready(box), 60, 1):
            log = sh("docker", "logs", box.name, check_exit=False)
            raise RuntimeError("the server did not start: " + (log.stdout + log.stderr)[-700:] + box.says("cat /tmp/log /var/log/valkey/*.log")[-900:])

    def restart(self, box, ready):
        if self.own:
            box.restart()
        else:
            box.sh(self.stop_text)
        self.start(box, ready)


def run_kits(row, kits, variants, ready, truth, service, owner="root"):
    """Each variant is (name, what to do while the server runs, what to change in the files)."""
    sh("docker", "network", "create", NET, check_exit=False)
    certificate()

    def one(kit):
        try:
            kit.prepare()
            other = kit.other()
        except BaseException as error:
            check(row, False, f"{kit.what}: not installed: {str(error)[-900:]}")
            return
        for name, before, change in variants(kit):
            box = None
            try:
                box = kit.new()
                give_certificate(box, owner)
                kit.start(box, ready)
                if before:
                    box.sh(before)
                if before or change:
                    box.sh(change or ":")
                    kit.restart(box, ready)
                compare(row, f"{kit.what}, {name}", box, truth(box, other, kit), service)
            except BaseException as error:
                traceback.print_exc()
                check(row, False, f"{kit.what}, {name}: did not finish: {type(error).__name__}: {str(error)[-900:]}")
            finally:
                if box:
                    box.remove()
        other.remove()
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(one, kits))


def listens(port):
    return lambda box: box.sh(f"bash -c '</dev/tcp/127.0.0.1/{port}'", ok=False).returncode == 0


# --- PostgreSQL ---

def postgres_truth(box, other, _):
    def sql(text):
        return box.sh(f'psql -XAt -F "|" -c "{text}"', "postgres").stdout.strip()
    there = f"-h {box.address} -U postgres postgres"
    ping = "psql -XAtw -c 'select 7'"
    far = other.sh(f"pg_isready -h {box.address}", ok=False).returncode in (0, 1)
    tries = {
        "127.0.0.1": box.says(f"{ping} -h 127.0.0.1 -U postgres postgres", "nobody"),
        "the socket": box.says(f"{ping} -U postgres postgres", "nobody"),
        "another computer": other.says(f"{ping} {there}"),
    }
    free = [name for name, text in tries.items() if text.splitlines()[-1:] == ["7"]]
    plain = other.says(f"PGSSLMODE=disable {ping} {there}")
    takes_plain = far and "no pg_hba.conf entry" not in plain
    rules = [line.split("|") for line in sql("select type, coalesce(address,''), coalesce(netmask,''), auth_method from pg_hba_file_rules order by line_number").splitlines()]
    wide = [r for r in rules if r[0] != "local" and r[3] != "reject" and (r[1] == "all" or r[2] in ("0.0.0.0", "::"))]
    openly = [r for r in rules if r[3] == "password" and r[0] not in ("local", "hostssl") and not r[1].startswith("127.")]
    form, log = sql("show password_encryption"), sql("show log_connections")
    return {
        "postgres_sign_in": (state(free), f"no password needed from {free or 'nowhere'}"),
        "postgres_passwords": (state(form in ("md5", "on") or far and openly), f"password_encryption is {form}, {len(openly)} rules with password"),
        "postgres_addresses": (state(far and wide), f"{'reached' if far else 'not reached'} from another computer, {len(wide)} rules for all"),
        "postgres_tls": (state(takes_plain), f"without TLS another computer gets {plain[-90:]!r}"),
        "postgres_log": (state(log in ("off", "")), f"log_connections is {log!r}"),
    }


def postgres_variants(kit):
    here = f"cd {kit.more['folder']}; mkdir extra; echo \"include_dir = 'extra'\" >> postgresql.conf; "
    done = "; chown -R postgres ."
    sql = "su postgres -c \"psql -XAtc \\\"{}\\\"\""
    every = "echo \"listen_addresses = '*'\" > extra/10.conf; "
    return [
        ("as installed", "", ""),
        ("open", sql.format("alter system set password_encryption = 'md5'"), here + every + "{ echo 'host all all 0.0.0.0/0 trust'; cat pg_hba.conf; } > extra/hba; cat extra/hba > pg_hba.conf" + done),
        ("weak", "", here + every + "echo 'log_connections = on' > extra/20.conf; printf 'local all all peer\nhost all all 0.0.0.0 0.0.0.0 password\n' > pg_hba.conf" + done),
        ("careful", "", here + every + "printf \"ssl = on\nssl_cert_file = '/tls/server.crt'\nssl_key_file = '/tls/server.key'\n\" > extra/20.conf; "
         "printf 'log_connections = on\npassword_encryption = scram-sha-256\n' > extra/30.conf; "
         "printf 'local all all peer\nhostssl all all samenet scram-sha-256\nhost all all 127.0.0.1/32 scram-sha-256\n' > pg_hba.conf" + done),
        ("closed by alter system", sql.format("alter system set listen_addresses = 'localhost'"), here + every + "echo 'host all all 0.0.0.0/0 scram-sha-256' >> pg_hba.conf" + done),
    ]


def postgres(row):
    debian = dict(install=APT + "postgresql", start="pg_ctlcluster $(ls /etc/postgresql) main start", stop="pg_ctlcluster $(ls /etc/postgresql) main stop", folder="/etc/postgresql/*/main")
    # initdb as in the setup command of the package, which wants systemd.
    rocky = dict(install=DNF + "postgresql-server; mkdir -p /run/postgresql; chown postgres /run/postgresql; su postgres -c 'initdb -D /var/lib/pgsql/data --auth=ident'",
                 start="su postgres -c 'pg_ctl -D /var/lib/pgsql/data -l /tmp/log -w start'", stop="su postgres -c 'pg_ctl -D /var/lib/pgsql/data -w stop'", folder="/var/lib/pgsql/data")
    own = dict(env=("POSTGRES_PASSWORD=" + WORD,), folder='"$PGDATA"')
    run_kits(row, [
        Kit("PostgreSQL of Debian 12", DEBIAN12, **debian), Kit("PostgreSQL of Debian 13", DEBIAN13, **debian), Kit("PostgreSQL of Ubuntu 24.04", UBUNTU24, **debian),
        Kit("PostgreSQL of Rocky 8", ROCKY8, **rocky), Kit("PostgreSQL of Rocky 9", ROCKY9, **rocky),
        Kit("image postgres:17", "postgres:17@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57", **own),
        Kit("image postgres:18", "postgres:18@sha256:6ffe8a1f493d046f17c6ba72238347d9b9c63bf90d1dd385ecee394942eaf8bc", **own),
    ], postgres_variants, lambda box: listens(5432)(box) and box.sh("psql -XAtc 'select 7'", "postgres", ok=False).returncode == 0, postgres_truth, "PostgreSQL", "postgres")


# --- MySQL and MariaDB ---

def mysql_truth(box, other, kit):
    client = kit.more["client"]
    done = box.sh(f"{client} -NBe \"select lower(variable_name), variable_value from performance_schema.global_variables\" || {client} -NBe 'show global variables'", ok=False)
    value = dict((line.split("\t") + [""])[:2] for line in done.stdout.splitlines())
    if "local_infile" not in value:
        raise RuntimeError("the settings of the server are not known: " + done.stderr[-300:])
    # A new MariaDB has an account without a name, which may do next to nothing. Who reads the accounts is not checked at all.
    stranger = box.says(f"MYSQL_PWD= {client} -u somebody_else -NBe 'select count(*) > 0 from mysql.user'")
    plain = other.says(f"{client} {kit.more['plain']} --connect-timeout=5 -h {box.address} -u probe -NBe 'select 7'")
    answer = "yes" if plain.splitlines()[-1:] == ["7"] else "only TLS" if "insecure transport" in plain.lower() else "no" if re.search(r"\((2002|2003|110|111)\b|ERROR 200[23]", plain) else ""
    if not answer and "Access denied" in plain and other.says(f"{client} {kit.more['tls']} --connect-timeout=5 -h {box.address} -u probe -NBe 'select 7'").splitlines()[-1:] == ["7"]:
        answer = "only TLS"  # MariaDB 10.11 does not name the reason
    if not answer:
        raise RuntimeError("the other computer got " + plain[-300:])
    # MySQL 8 also listens for its X protocol.
    second = other.sh(f"timeout 4 bash -c '</dev/tcp/{box.address}/33060'", ok=False).returncode == 0 and value.get("require_secure_transport", "OFF") != "ON"
    return {
        "mysql_sign_in": (state(stranger.splitlines()[-1:] == ["1"]), f"a stranger gets {stranger[-60:]!r}"),
        "mysql_tls": (state(answer == "yes" or second), f"another computer without TLS: {answer}" + (", and port 33060 is open" if second else "")),
        "mysql_files": (state(value["local_infile"] == "ON" or value.get("secure_file_priv", "") == ""), f"local_infile is {value['local_infile']}, secure_file_priv is {value.get('secure_file_priv')!r}"),
    }


def mysql_variants(kit):
    late = f"> {kit.more['folder']}/zz-trial.cnf"

    def write(*lines, part="mysqld"):
        return f"printf '[{part}]\n" + "\n".join(lines) + f"\n' {late}"
    out = [
        ("as installed", "", ""),
        ("open", "", write("bind-address = 0.0.0.0", "local-infile", 'secure-file-priv = ""')),
        ("sign-in switched off", "", write("bind-address = 0.0.0.0", "skip-grant-tables")),
        ("careful", "", write("bind-address = 0.0.0.0", "require_secure_transport = ON", "local_infile = 0", "secure-file-priv = /tmp", "ssl-cert = /tls/server.crt", "ssl-key = /tls/server.key")),
        ("bound to this computer", "", write("bind-address = 127.0.0.1")),
        ("two first files", "", f"rm -f {kit.more['folder']}/zz-trial.cnf; " + "for f in /etc/my.cnf /etc/mysql/my.cnf; do mkdir -p $(dirname $f); [ -e $f ] || printf '[mysqld]\nrequire_secure_transport = ON\nssl-cert = /tls/server.crt\nssl-key = /tls/server.key\n' > $f; done"),
    ]
    if kit.more["client"] == "mysql":
        out.append(("set persist", f"{kit.more['client']} -e 'set persist require_secure_transport = on; set persist local_infile = on'", ""))
    return out


def mysql_ready(box):
    said = box.says("$(command -v mysqladmin || command -v mariadb-admin) ping")
    return "is alive" in said or "Access denied" in said


PROBE = "create user probe@'%' identified by '$W'"


def mysql(row):
    shared = dict(client="mysql", plain="--ssl-mode=DISABLED --get-server-public-key", tls="--ssl-mode=REQUIRED")
    rocky = dict(shared, install=DNF + "mysql-server mysql; mysqld --initialize-insecure --user=mysql; (mysqld --user=mysql > /tmp/log 2>&1 &) ; sleep 12; "
                 f"MYSQL_PWD= mysql -e \"{PROBE}; alter user root@localhost identified by '$W'\"; mysqladmin shutdown", start="mysqld --user=mysql > /tmp/log 2>&1",
                 stop="mysqladmin shutdown || pkill -x mysqld; while pgrep -x mysqld; do sleep 1; done", folder="/etc/my.cnf.d")
    ubuntu = dict(rocky, install=APT + "mysql-server procps; mkdir -p /run/mysqld; chown mysql /run/mysqld; (mysqld --user=mysql > /tmp/log 2>&1 &) ; sleep 12; "
                  f"MYSQL_PWD= mysql -e \"{PROBE}; alter user root@localhost identified by '$W'\"; mysqladmin shutdown", folder="/etc/mysql/mysql.conf.d")
    own = dict(shared, env=("MYSQL_ROOT_PASSWORD=" + WORD, "MYSQL_USER=probe", "MYSQL_PASSWORD=" + WORD), folder="/etc/mysql/conf.d")
    run_kits(row, [
        Kit("MySQL of Ubuntu 24.04", UBUNTU24, **ubuntu), Kit("MySQL of Rocky 8", ROCKY8, **rocky), Kit("MySQL of Rocky 9", ROCKY9, **rocky),
        Kit("image mysql:8.4", "mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea", **own),
        Kit("image mysql:9", "mysql:9@sha256:5f4a2cb7e07ec00c119d129fea05b4f6013017ff1967eec9754c33dbb076be96", **own),
    ], mysql_variants, started_twice(mysql_ready), mysql_truth, "MySQL or MariaDB", "mysql")


def mariadb(row):
    shared = dict(client="mariadb", plain="--skip-ssl", tls="--ssl --skip-ssl-verify-server-cert")
    start = "mkdir -p /run/mysqld; chown mysql /run/mysqld; $(command -v mariadbd || command -v mysqld || command -v /usr/libexec/mariadbd || command -v /usr/libexec/mysqld) --user=mysql > /tmp/log 2>&1"
    stop = "mariadb-admin shutdown || pkill -x 'mariadbd|mysqld'; while pgrep -x 'mariadbd|mysqld'; do sleep 1; done"
    first = f"({start} &) ; sleep 10; mariadb -e \"{PROBE}\"; mariadb-admin shutdown"
    debian = dict(shared, install=APT + "mariadb-server procps; " + first, start=start, stop=stop, folder="/etc/mysql/mariadb.conf.d")
    rocky = dict(shared, install=DNF + "mariadb-server mariadb; mariadb-install-db --user=mysql > /dev/null; " + first, start=start, stop=stop, folder="/etc/my.cnf.d")
    own = dict(shared, env=("MARIADB_ROOT_PASSWORD=" + WORD, "MARIADB_USER=probe", "MARIADB_PASSWORD=" + WORD), folder="/etc/mysql/conf.d")
    run_kits(row, [
        Kit("MariaDB of Debian 12", DEBIAN12, **debian), Kit("MariaDB of Debian 13", DEBIAN13, **debian), Kit("MariaDB of Ubuntu 24.04", UBUNTU24, **debian),
        Kit("MariaDB of Rocky 9", ROCKY9, **rocky), Kit("MariaDB of Rocky 10", ROCKY10, **rocky),
        Kit("image mariadb:11", "mariadb:11@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8", **own),
        Kit("image mariadb:12", "mariadb:12@sha256:b34e1f2b9d369e43e98f3345357ad009bbbe05ccba97c83f1ee616b6f614d021", **own),
    ], mysql_variants, started_twice(mysql_ready), mysql_truth, "MySQL or MariaDB", "mysql")


def started_twice(ready):
    """An official image first starts a server without a network, to make its users."""
    def both(box):
        if not ready(box):
            return False
        log = sh("docker", "logs", box.name, check_exit=False)
        text = log.stdout + log.stderr
        return "ntrypoint" not in text or "init process done" in text or "init process complete" in text
    return both


# --- Redis and Valkey ---

def redis_truth(box, other, kit):
    cli = kit.more["cli"]
    f = kit.more["file"]
    ports = dict(re.findall(r"^(port|tls-port) (\d+)", box.sh(f"cat {f}").stdout, re.M))
    inside = box.says(f"{cli} -p {ports.get('port', '6379')} ping") if ports.get("port") != "0" else box.says(f"{cli} --tls --cacert /tls/server.crt -p {ports['tls-port']} ping")
    outside = other.says(f"timeout 5 {cli} -h {box.address} -p {ports.get('port', '6379') if ports.get('port') != '0' else 6379} ping")
    if not re.search("PONG|NOAUTH", inside) or not re.search("PONG|NOAUTH|DENIED|refused|closed|timed out", outside + ("timed out" if not outside else "")):
        raise RuntimeError(f"answers that mean nothing: {inside!r} {outside!r}")
    user = "--user app" if "user app" in box.says(f"cat {f} /etc/trial.acl") else ""
    tls = f"--tls --cacert /tls/server.crt -p {ports['tls-port']}" if ports.get("port") == "0" else ""
    risky = box.says(f"{cli} {tls} {user} --no-auth-warning -a $W config get 'enable-*-command'" if "NOAUTH" in inside else f"{cli} config get 'enable-*-command'").split()
    return {
        "redis_sign_in": (state("PONG" in inside or "PONG" in outside), f"without a password it says {inside[-60:]!r} here and {outside[-60:]!r} elsewhere"),
        "redis_tls": (state(re.search("PONG|NOAUTH", outside)), f"without TLS another computer gets {outside[-60:]!r}"),
        "redis_commands": (state("yes" in risky), f"{risky}"),
    }


def redis_variants(kit):
    f, cli = kit.more["file"], kit.more["cli"]
    major = kit.more["major"]
    every = "bind * -::*" if major >= 7 else "bind 0.0.0.0"

    def more(*lines):
        return "printf '" + "\n".join(lines) + f"\n' > /etc/trial.conf; echo 'include /etc/trial.conf' >> {f}"
    out = [
        ("as installed", "", ""),
        ("open", "", more(every, "protected-mode no", *(["enable-debug-command yes"] if major >= 7 else []))),
        ("password", "", more(every, "requirepass \"'$W'\"")),
    ]
    if major >= 6:
        out.append(("password only for TLS", "", more("requirepass '$W'", every) + f"; sed -i 's/^port .*/port 0/' {f}; printf 'tls-port 6380\ntls-cert-file /tls/server.crt\ntls-key-file /tls/server.key\ntls-ca-cert-file /tls/server.crt\ntls-auth-clients no\n' >> {f}"))
    if major < 7:
        # Since version 7 the protected mode also counts with bind. The files do not name the version.
        out.append(("no password, bound to all", "", more(every)))
    else:
        out.append(("no password, bind removed", "", f"sed -i 's/^bind .*//' {f}"))
    if major >= 6:
        out += [
            ("default user off", "", more("aclfile /etc/trial.acl") + "; printf 'user default off\nuser app on >'$W' ~* +@all\n' > /etc/trial.acl"),
            ("user file that does not name the default user", "", more("requirepass '$W'", "aclfile /etc/trial.acl") + "; printf 'user app on >'$W' ~* +@all\n' > /etc/trial.acl"),
            ("default user without a word about passwords", "", more("user default on ~* +@all", "user app on >'$W' ~* +@all")),
            ("default user with nopass after requirepass", "", more("requirepass '$W'", "user default on nopass ~* +@all")),
            ("written by config rewrite", f"{cli} config set requirepass $W; {cli} --no-auth-warning -a $W config rewrite", ""),
        ]
    return out


def redis(row):
    def kit(what, image, install, name, f, major):
        server, cli = name + "-server", name + "-cli"
        return Kit(what, image, install=install, start=f"mkdir -p /run/redis /run/valkey; {server} {f} --daemonize no --supervised no > /tmp/log 2>&1", stop=f"pkill -x {server}; while pgrep -x {server}; do sleep 1; done", cli=cli, file=f, major=major)

    def own(name, image, major):
        folder = f"/usr/local/etc/{name}"
        return kit("image " + image.split("@")[0], image, f"apt-get update -q; apt-get install -qy procps; mkdir -p {folder}; printf 'bind 127.0.0.1 -::1\nport 6379\ndir /tmp\n' > {folder}/{name}.conf", name, f"{folder}/{name}.conf", major)
    run_kits(row, [
        kit("Redis of Ubuntu 22.04", UBUNTU22, APT + "redis-server procps", "redis", "/etc/redis/redis.conf", 6),
        kit("Redis of Debian 12", DEBIAN12, APT + "redis-server procps", "redis", "/etc/redis/redis.conf", 7),
        kit("Valkey of Debian 13", DEBIAN13, APT + "valkey-server procps", "valkey", "/etc/valkey/valkey.conf", 8),
        kit("Redis of Rocky 8", ROCKY8, DNF + "redis", "redis", "/etc/redis.conf", 5),
        kit("Redis of Rocky 9", ROCKY9, DNF + "redis", "redis", "/etc/redis/redis.conf", 6),
        kit("Valkey of Rocky 10", ROCKY10, DNF + "valkey", "valkey", "/etc/valkey/valkey.conf", 8),
        own("redis", "redis:8@sha256:1a83f8503a70bf0197c8a1dbf96a12ade5954714e9170955cc6e9159431b7a71", 8),
        own("valkey", "valkey/valkey:9@sha256:4f4df4329a2987d49cc51196136f523cbba2f8bd331cca23a7d85ca058e2d28d", 9),
    ], redis_variants, lambda box: listens(6379)(box) or listens(6380)(box), redis_truth, "Redis or Valkey")


# --- MongoDB ---

def mongodb_truth(box, other, _):
    ask = "mongosh --quiet --tls --tlsAllowInvalidCertificates" if "requireTLS" in box.sh("cat /etc/mongod.conf").stdout else "mongosh --quiet"
    inside = box.says(f"{ask} --eval 'db.getSiblingDB(\"trial\").things.insertOne({{a: 1}}).acknowledged ? 1 : 0'")
    outside = other.says(f"mongosh --quiet 'mongodb://{box.address}/?serverSelectionTimeoutMS=4000' --eval 'db.hello().ok'")
    if inside.splitlines()[-1:] != ["1"] and not re.search("requires authentication|not authorized", inside):
        raise RuntimeError("an answer that means nothing: " + inside[-300:])
    return {
        "mongodb_sign_in": (state(inside.splitlines()[-1:] == ["1"]), f"without a name it says {inside[-80:]!r}"),
        "mongodb_tls": (state(outside.splitlines()[-1:] == ["1"]), f"without TLS another computer gets {outside[-80:]!r}"),
    }


def mongodb_variants(_):
    f = "/etc/mongod.conf"
    tls = "printf '  tls:\n    mode: requireTLS\n    certificateKeyFile: /tls/both.pem\n    CAFile: /tls/server.crt\n    allowConnectionsWithoutCertificates: true\n' > /tmp/t; "
    return [
        ("as installed", "", ""),
        ("open", "", f"sed -i \"s/^  bindIp:.*/  bindIp: 127.0.0.1,$(getent hosts $(cat /etc/hostname) | cut -d' ' -f1)/\" {f}"),
        ("open, in the short form", "", f"sed -i '/^net:/d; /^  port:/d; /^  bindIp:/d' {f}; printf 'net.bindIpAll: true\nsecurity.authorization: disabled\n' >> {f}"),
        ("sign-in, short form", "", f"printf 'security.authorization: enabled\n' >> {f}"),
        ("careful", "", tls + f"sed -i 's/^  bindIp:.*/  bindIpAll: true/; /^  bindIpAll/r /tmp/t' {f}; sed -i '/^#security:/d' {f}; printf 'security:\n  authorization: enabled\n' >> {f}"),
    ]


def mongodb(row):
    sh("bash", os.path.join(os.path.dirname(os.path.abspath(__file__)), "get.sh"), *MONGO_KEY, os.path.join(WORK, "mongo.asc"))
    with open(os.path.join(WORK, "mongo.asc")) as f:
        key = f.read()
    put = f"cat > /etc/mongo.asc <<'END'\n{key}\nEND\n"
    run = dict(start="mongod -f /etc/mongod.conf > /tmp/log 2>&1", stop="pkill -x mongod; while pgrep -x mongod; do sleep 1; done")
    own = "printf 'storage:\n  dbPath: /data/db\nnet:\n  port: 27017\n  bindIp: 127.0.0.1\n' > /etc/mongod.conf"
    run_kits(row, [
        Kit("MongoDB 8.0 on Ubuntu 24.04", UBUNTU24, install=put + APT + "ca-certificates gnupg procps; gpg --dearmor < /etc/mongo.asc > /etc/mongo.gpg; "
            "echo 'deb [signed-by=/etc/mongo.gpg] https://repo.mongodb.org/apt/ubuntu noble/mongodb-org/8.0 multiverse' > /etc/apt/sources.list.d/mongo.list; apt-get update -q; apt-get install -qy mongodb-org", **run),
        Kit("MongoDB 8.0 on Rocky 9", ROCKY9, install=put + "printf '[mongo]\nname=mongo\nbaseurl=https://repo.mongodb.org/yum/redhat/9/mongodb-org/8.0/x86_64/\ngpgcheck=1\ngpgkey=file:///etc/mongo.asc\n' > /etc/yum.repos.d/mongo.repo; "
            + DNF + "mongodb-org", **run),
        Kit("image mongo:8", "mongo:8@sha256:34be06c7f5c32c92e765027e9a06b6dd7765906e724a809e3e988155695bf236", install=own, **run),
        Kit("image mongo:7", "mongo:7@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208", install=own, **run),
    ], mongodb_variants, listens(27017), mongodb_truth, "MongoDB")


# --- nginx ---

def fetch(box, path, *options, port=80):
    """This runner is the other computer. The path is sent as it is written."""
    return subprocess.run(["curl", "-sik", "--path-as-is", "--max-time", "10", *options, f"http://{box.address}:{port}{path}"], capture_output=True, errors="replace").stdout


def nginx_truth(box, _, __):
    told = box.sh("nginx -T 2>/dev/null").stdout
    lines = [re.sub(r"\s+", " ", re.sub(r";\s*#.*", ";", line)).strip() for line in told.splitlines() if not line.strip().startswith("#")]
    protocols = [line for line in lines if line.startswith("ssl_protocols ")]
    old = [line for line in protocols if re.search(r"TLSv1(?:\.1)?[ ;]|SSLv", line)]
    tls = [line for line in lines if re.match(r"listen .*\bssl\b", line)]
    seen = {path: fetch(box, path, port=port) for port, path in [(80, "/"), (8081, "/files/"), (8081, "/quiet/"), (8081, "/img../beside.txt"), (8081, "/pic../beside.txt"),
                                                                 (8081, "/old/%0d%0aPlanted:%20yes"), (8081, "/head/%0d%0aPlanted:%20yes"), (8081, "/disk/passwd"), (8081, "/passwd")]}
    listing = [path for path, text in seen.items() if "Index of" in text]
    above = [path for path, text in seen.items() if "beside the folder" in text]
    breaks = [path for path, text in seen.items() if re.search(r"^Planted: yes", text.split("\n\n")[0], re.M)]
    wide = [path for path, text in seen.items() if "root:x:0:0" in text]
    return {
        "nginx_tls": ("fail" if old else "unknown" if tls and not protocols else "pass", f"nginx -T shows {protocols}"),
        "nginx_listing": (state(listing), f"lists of files at {listing}"),
        "nginx_alias": (state(above), f"a file above the folder at {above}"),
        "nginx_line_breaks": (state(breaks), f"a planted header at {breaks}"),
        "nginx_folders": (state(wide), f"the file passwd at {wide}"),
    }


def nginx_variants(kit):
    site = kit.more["site"]
    things = "mkdir -p /srv/files/sub /srv/img /etc/nginx/parts; echo 'beside the folder' > /srv/beside.txt; chmod -R a+rX /srv; "
    return [
        ("as installed", "", ""),
        ("careless", "", things + f"""cat > /etc/nginx/parts/more.conf <<'END'
location /old {{ return 302 https://shop.example$uri; }}
location /head {{ add_header X-Path "a$document_uri" always; return 204; }}
location ^~ /pic {{ alias /srv/img/; }}
END
cat > {site} <<'END'
server {{
  listen 8081 default_server;
  ssl_protocols TLSv1.1 TLSv1.2;  # for the sites below
  root /etc;
  location /files/ {{ alias /srv/files/; autoindex on; }}
  location /img {{ alias /srv/img/; }}
  include parts/*.conf;
}}
END
{kit.more['link']}"""),
        ("careful", "", things + f"""sed -i 's/ssl_protocols .*;/ssl_protocols TLSv1.2 TLSv1.3;/' /etc/nginx/nginx.conf
cat > {site} <<'END'
server {{
  listen 8081 default_server;
  root /srv/files;
  autoindex off;
  location /img/ {{ alias /srv/img/; }}
  location /pic {{ alias /srv/img; }}
  location /old {{ return 302 https://shop.example$request_uri; }}
  location /head {{ return 200 "you asked for $uri"; }}
}}
server {{
  listen 8443 ssl;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_certificate /tls/server.crt;
  ssl_certificate_key /tls/server.key;
}}
END
{kit.more['link']}"""),
        ("TLS without a word about versions", "", f"sed -i '/ssl_protocols/d' /etc/nginx/nginx.conf; printf 'server {{\n  listen 8443 ssl;\n  ssl_certificate /tls/server.crt;\n  ssl_certificate_key /tls/server.key;\n}}\n' > {site}; {kit.more['link']}"),
    ]


def nginx(row):
    run = dict(start="nginx > /tmp/log 2>&1", stop="nginx -s stop; sleep 1")
    debian = dict(run, install=APT + "nginx", site="/etc/nginx/sites-available/trial", link="ln -s /etc/nginx/sites-available/trial /etc/nginx/sites-enabled/trial")
    rocky = dict(run, install=DNF + "nginx", site="/etc/nginx/conf.d/trial.conf", link=":")
    own = dict(site="/etc/nginx/conf.d/trial.conf", link=":")
    run_kits(row, [
        Kit("nginx of Debian 12", DEBIAN12, **debian), Kit("nginx of Debian 13", DEBIAN13, **debian), Kit("nginx of Ubuntu 24.04", UBUNTU24, **debian),
        Kit("nginx of Rocky 8", ROCKY8, **rocky), Kit("nginx of Rocky 9", ROCKY9, **rocky),
        Kit("image nginx:1.31", "nginx:1.31@sha256:d7651a0bea498cc758e97b83fd83bfd43971169f4a5ef8009ccda1cec48813e7", **own),
    ], nginx_variants, listens(80), nginx_truth, "nginx")


# --- Apache ---

def apache_truth(box, _, kit):
    shown = box.says(kit.more["show"])
    active = [line.strip() for line in shown.splitlines() if not line.startswith("#")]
    if not any(line.startswith("Listen") for line in active):
        raise RuntimeError("Apache does not show its settings: " + shown[-400:])
    protocols = [line for line in active if line.startswith("SSLProtocol")]
    engine = [line for line in active if line.lower() == "sslengine on"]
    old = [line for line in protocols if re.search(r"(^|[ +])(TLSv1|TLSv1\.1|SSLv3|all)($| )", line.removeprefix("SSLProtocol")) and "-TLSv1.1" not in line]
    # A page of its own would hide the list of files.
    lists = [path for path in ("/list/", "/icons/") if "Index of" in fetch(box, path)]
    trace = fetch(box, "/", "-X", "TRACE").split(" ")[1:2]
    status = fetch(box, "/server-status").split(" ")[1:2]
    return {
        "apache_tls": ("fail" if old else "unknown" if engine and not protocols else "pass", f"active: {protocols}"),
        "apache_listing": (state(lists), f"lists of files at {lists}"),
        "apache_root": None,
        "apache_status": (state(status == ["200"]), f"/server-status answers {status}"),
        "apache_trace": (state(trace == ["200"]), f"TRACE answers {trace}"),
    }


def apache_truth_with_disk(box, other, kit):
    """An alias to a folder that no setting names shows whether the disk is open. It is made last and taken away again."""
    out = apache_truth(box, other, kit)
    box.sh(f"mkdir -p /opt/probe; echo 'from the disk' > /opt/probe/x.txt; cp {kit.more['last']} /tmp/last; printf '\nAlias /disk-probe /opt/probe\n' >> {kit.more['last']}; {kit.more['reload']}; sleep 2")
    answer = fetch(box, "/disk-probe/x.txt")
    box.sh(f"cat /tmp/last > {kit.more['last']}; {kit.more['reload']}")
    out["apache_root"] = (state("from the disk" in answer), f"a file in /opt answers {answer.split(' ')[1:2]}")
    return out


def apache_variants(kit):
    site, root = kit.more["site"], kit.more["root"]
    lists = f"mkdir -p {root}/list; echo x > {root}/list/x.txt"
    return [
        ("as installed", "", lists),
        ("careless", "", lists + f"""; cat > {site} <<'END'
<Directory />
  Require all granted
</Directory>
<Directory "{root}">
  Options +Indexes \\
    +FollowSymLinks
  Require all granted
</Directory>
<Location "/server-status">
  SetHandler server-status
  Require all granted
</Location>
TraceEnable on
END
"""),
        ("careful, in a file of its own", "", lists + f"""; cat > {site} <<'END'
<Directory "/var/www">
  Options -Indexes
</Directory>
<Directory "{root}">
  Options -Indexes
</Directory>
<Directory "{root}/">
  Options -Indexes
</Directory>
<Directory "/usr/share/httpd/icons">
  Options -Indexes
</Directory>
<Directory "/home/*/public_html">
  Options -Indexes
</Directory>
<Location "/server-status">
  SetHandler server-status
  Require local
</Location>
TraceEnable off
END
"""),
        ("status page for one network", "", lists + f"""; cat > {site} <<'END'
<Location "/server-status">
  SetHandler server-status
  Require ip 192.0.2.0/24
</Location>
END
"""),
        ("TLS", "", lists + "; " + kit.more["tls"]),
        ("TLS with old versions", "", lists + "; " + kit.more["tls"] + f"; printf 'SSLProtocol all -SSLv3\n' > {site}; " + kit.more["clear"]),
        ("TLS with new versions", "", lists + "; " + kit.more["tls"] + f"; printf 'SSLProtocol -all +TLSv1.2 +TLSv1.3\n' > {site}; " + kit.more["clear"]),
    ]


def apache(row):
    debian = dict(install=APT + "apache2", start="apache2ctl start > /tmp/log 2>&1", stop="apache2ctl stop; sleep 2", reload="apache2ctl restart", root="/var/www/html",
                  site="/etc/apache2/conf-enabled/zz-trial.conf", last="/etc/apache2/apache2.conf",
                  show='apache2ctl -C "LoadModule info_module /usr/lib/apache2/modules/mod_info.so" -t -D DUMP_CONFIG',
                  tls="a2enmod -q ssl; a2ensite -q default-ssl; sed -i 's#/etc/ssl/certs/ssl-cert-snakeoil.pem#/tls/server.crt#; s#/etc/ssl/private/ssl-cert-snakeoil.key#/tls/server.key#' /etc/apache2/sites-available/default-ssl.conf",
                  clear="sed -i 's/^.*SSLProtocol.*//' /etc/apache2/mods-available/ssl.conf")
    rocky = dict(install=DNF + "httpd mod_ssl; mkdir -p /run/httpd; mv /etc/httpd/conf.d/ssl.conf /root/ssl.conf", start="httpd -k start > /tmp/log 2>&1", stop="httpd -k stop; sleep 2", reload="httpd -k restart", root="/var/www/html",
                 site="/etc/httpd/conf.d/zz-trial.conf", last="/etc/httpd/conf/httpd.conf", show="httpd -t -D DUMP_CONFIG",
                 tls="sed 's#/etc/pki/tls/certs/localhost.crt#/tls/server.crt#; s#/etc/pki/tls/private/localhost.key#/tls/server.key#' /root/ssl.conf > /etc/httpd/conf.d/ssl.conf", clear=":")
    at = "/usr/local/apache2"
    own = dict(reload="httpd -k graceful", root=at + "/htdocs", site=at + "/conf/extra/zz-trial.conf", last=at + "/conf/httpd.conf", show=f'httpd -C "LoadModule info_module {at}/modules/mod_info.so" -t -D DUMP_CONFIG',
               tls=f"sed -i 's/^#\\(LoadModule .*mod_ssl.so\\)/\\1/; s/^#\\(LoadModule .*mod_socache_shmcb.so\\)/\\1/; s/^#\\(Include conf.extra.httpd-ssl.conf\\)/\\1/' {at}/conf/httpd.conf; "
                   f"cp /tls/server.crt /tls/server.key {at}/conf/", clear=f"sed -i 's/^SSLProtocol.*//' {at}/conf/extra/httpd-ssl.conf")
    kits = [Kit("Apache of Debian 12", DEBIAN12, **debian), Kit("Apache of Ubuntu 24.04", UBUNTU24, **debian), Kit("Apache of Rocky 8", ROCKY8, **rocky), Kit("Apache of Rocky 9", ROCKY9, **rocky),
            Kit("image httpd:2.4", "httpd:2.4@sha256:1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc", **own)]

    def variants(kit):
        include = f"\ngrep -q zz-trial {at}/conf/httpd.conf || echo 'IncludeOptional conf/extra/zz-trial*.conf' >> {at}/conf/httpd.conf" if kit.own else ""
        return [(name, before, change + include) for name, before, change in apache_variants(kit)]
    run_kits(row, kits, variants, listens(80), apache_truth_with_disk, "Apache")


# --- this runner, and systems without a server ---

def live(row):
    """The servers that stand on the runner of GitHub, with the real /."""
    sh("docker", "network", "create", NET, check_exit=False)
    me = Live()
    me.sh("export DEBIAN_FRONTEND=noninteractive; apt-get update -q; apt-get install -qy redis-server postgresql mysql-server nginx apache2")
    for name in ("postgresql", "mysql", "redis-server"):
        me.sh(f"systemctl start {name}")
    me.sh("mysql -u root -e \"create user probe@'%' identified by '$W'\"")
    client = Box(UBUNTU24)
    try:
        client.sh(APT + "postgresql-client mysql-client redis-tools")
        mysql_kit = Kit("", "", client="mysql -u root", plain="--ssl-mode=DISABLED --get-server-public-key", tls="--ssl-mode=REQUIRED")
        wait(lambda: listens(3306)(me) and listens(5432)(me) and listens(6379)(me), 60, 1)
        compare(row, "this runner", me, postgres_truth(me, client, None), "PostgreSQL")
        compare(row, "this runner", me, mysql_truth(me, client, mysql_kit), "MySQL or MariaDB")
        compare(row, "this runner", me, redis_truth(me, client, Kit("", "", cli="redis-cli", file="/etc/redis/redis.conf")), "Redis or Valkey")
        me.sh("systemctl stop apache2; systemctl start nginx")
        compare(row, "this runner", me, nginx_truth(me, None, None), "nginx")
        me.sh("systemctl stop nginx; systemctl start apache2")
        apache_kit = Kit("", "", show='apache2ctl -C "LoadModule info_module /usr/lib/apache2/modules/mod_info.so" -t -D DUMP_CONFIG', last="/etc/apache2/apache2.conf", reload="apache2ctl graceful")
        me.sh("mkdir -p /var/www/html/list; touch /var/www/html/list/x")
        compare(row, "this runner", me, apache_truth_with_disk(me, None, apache_kit), "Apache")
    finally:
        client.remove()
    # Without the rights to read a file nothing of it passes.
    done = sh(BIN, "check", "services", "--json", check_exit=False)
    mine = {c["id"]: c for c in json.loads(done.stdout)["checks"]}
    hidden = [c["status"] for n, c in mine.items() if n.startswith(("postgres_", "redis_"))]
    check(row, hidden and "pass" not in hidden, f"this runner, without root: PostgreSQL and Redis {hidden}: {mine.get('redis_sign_in', {}).get('detail')}")

    for what, image, install in [
        ("Debian 12 as it is", DEBIAN12, ":"), ("Rocky 9 as it is", ROCKY9, ":"),
        ("Debian 12 with client programs only", DEBIAN12, APT + "mariadb-client postgresql-client redis-tools"),
        ("Debian 13 with client programs only", DEBIAN13, APT + "mariadb-client postgresql-client valkey-tools"),
        ("Ubuntu 24.04 with client programs only", UBUNTU24, APT + "mysql-client postgresql-client redis-tools"),
        ("Rocky 9 with client programs only", ROCKY9, DNF + "mysql postgresql"), ("Rocky 10 with client programs only", ROCKY10, DNF + "mariadb postgresql"),
    ]:
        box = Box(image)
        box.sh(install)
        report = read(box.files())
        parts = box.says("grep -rn '^ *\\[' /etc/my* | head -40") if report["total"] else ""
        check(row, report["total"] == 0 and any("were found" in n for n in report["notes"]), f"{what}: {[(c['file'], c['id'], c['status']) for c in report['checks']]} {report['notes']} {parts}")
        box.remove()


PARTS = {"postgres": postgres, "mysql": mysql, "mariadb": mariadb, "redis": redis, "mongodb": mongodb, "nginx": nginx, "apache": apache, "live": live}

if __name__ == "__main__":
    part = sys.argv[1]
    run_row("services-" + part, lambda: PARTS[part]("services-" + part))
