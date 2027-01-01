"""A Samba Active Directory domain controller in a container.

The domain CORP.EXAMPLE is made with a clock that is 400 days back, so that its
first accounts are as old as those of a real company. SAMBA_IMAGE names an image
made from samba_dc.Dockerfile. Needs root and docker.
"""
import os
import secrets
import subprocess
import tempfile

from lib import sh, wait

REALM, BASE, HOST = "CORP.EXAMPLE", "DC=corp,DC=example", "dc1.corp.example"
NET, CABLE, GATEWAY, ADDRESS = "onesec-dc", "dc0", "10.91.0.1", "10.91.0.10"
SAM = "/var/lib/samba/private/sam.ldb"
TLS = "/var/lib/samba/private/tls"
OLD = "400 days ago"


def password():
    """Long, and with the four kinds of signs that a domain wants."""
    return "Aa1-" + secrets.token_hex(12)


class Domain:
    def __init__(self):
        self.folder = tempfile.mkdtemp(prefix="dc-")
        os.chmod(self.folder, 0o755)
        self.server = None
        sh("docker", "network", "create", "--subnet", "10.91.0.0/24", "--gateway", GATEWAY, "-o", "com.docker.network.bridge.name=" + CABLE, NET)
        sh("docker", "run", "-d", "--name", "lab-dc", "--hostname", HOST, "--privileged", "--network", NET, "--ip", ADDRESS, os.environ["SAMBA_IMAGE"], "sleep", "infinity")
        self.run("faketime", OLD, "samba-tool", "domain", "provision", "--realm=" + REALM, "--domain=CORP", "--server-role=dc",
                 "--dns-backend=SAMBA_INTERNAL", "--host-name=dc1", "--host-ip=" + ADDRESS, "--adminpass=" + password())
        with open("/etc/hosts", "a") as f:
            f.write(f"{ADDRESS} {HOST} other.corp.example\n")
        print(self.run("samba", "--version"), flush=True)

    def run(self, *args, text=None, ok=True):
        done = sh("docker", "exec", "-i", "lab-dc", *args, input=text, check_exit=ok, errors="replace")
        return done.stdout if ok else done.stdout + done.stderr

    def start(self, *options):
        self.server = subprocess.Popen(["docker", "exec", "lab-dc", "samba", "--foreground", "--no-process-group", *options],
                                       stdout=open(os.path.join(self.folder, "samba.log"), "ab"), stderr=subprocess.STDOUT)

        def up():
            return sh("ldapsearch", "-x", "-LLL", "-H", "ldap://" + ADDRESS, "-s", "base", "-b", "", "defaultNamingContext", check_exit=False).returncode == 0
        if not wait(up, 60, 1):
            raise RuntimeError("Samba did not start: " + self.log())

    def stop(self):
        self.run("pkill", "-x", "samba", ok=False)
        self.server.wait(30)
        wait(lambda: not self.run("pgrep", "samba", ok=False).strip(), 20)

    def log(self):
        with open(os.path.join(self.folder, "samba.log"), errors="replace") as f:
            return f.read()[-3000:]

    def user(self, name, when=None):
        """Make an account and return its password."""
        key = password()
        clock = ["faketime", when] if when else []
        self.run(*clock, "samba-tool", "user", "create", name, key)
        return key

    def modify(self, text):
        """Change the database itself, as an administrator at the controller can."""
        self.run("ldbmodify", "-H", SAM, text=text)

    def flags(self, name, number, of="Users"):
        self.modify(f"dn: CN={name},CN={of},{BASE}\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: {number}\n")

    def certificate(self):
        """Give the server a certificate of an authority of our own. Returns the file of the authority."""
        at = lambda name: os.path.join(self.folder, name)
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=Lab authority", "-keyout", at("ca.key"), "-out", at("ca.pem"))
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + HOST, "-keyout", at("key.pem"), "-out", at("dc.csr"))
        with open(at("names"), "w") as f:
            f.write("subjectAltName=DNS:" + HOST)
        sh("openssl", "x509", "-req", "-in", at("dc.csr"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"), "-CAcreateserial", "-days", "30", "-extfile", at("names"), "-out", at("cert.pem"))
        self.run("mkdir", "-p", TLS)
        for name in ("ca.pem", "cert.pem", "key.pem"):
            sh("docker", "cp", at(name), f"lab-dc:{TLS}/{name}")
            self.run("chown", "root:root", f"{TLS}/{name}")
            self.run("chmod", "600", f"{TLS}/{name}")
        return at("ca.pem")
