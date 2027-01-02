"""The AWS account check against Moto, an imitation of AWS, on a throwaway machine.

It builds an account with known faults, scans it with the code of 1-SEC, runs
the commands that the alerts print with the real AWS CLI, and scans again.
Moto (Apache-2.0) is pinned in moto-requirements.txt and is used only here.

An imitation is not a real account. What Moto does not do is listed below. For
the one call that it does not have, the script checks that 1-SEC says "unknown".
The Go test corrects two S3 answers of Moto that differ from the AWS
documentation (see likeS3 in awsposture_imitation_test.go).

Two small servers here stand in for what Moto lacks: the report on used rights,
and the services that give keys to an EC2 machine or a container. The AWS library
for Python reads both first, so their form is the one that it expects.

Needs: a venv with moto-requirements.txt, the AWS CLI in version 2 (version 1 sent
the RDS commands to the real AWS in spite of the endpoint), the test binary of
internal/collect in ONESEC_COLLECT_TEST, the program in ONESEC_BIN, and 123456789012.localhost in
/etc/hosts (the AWS CLI puts the account in front of the host for S3 Control).
No AWS account and no real key: everything stays on 127.0.0.1.
"""
import datetime
import gzip
import http.client
import http.server
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib  # noqa: E402

ACCOUNT = "123456789012"
REGION, EMPTY_REGION = "us-east-1", "eu-west-1"
STRANGER = "210987654321"
WORK = tempfile.mkdtemp(prefix="onesec-aws-")
PORT = lib.free_port()
TEST = os.path.abspath(os.environ["ONESEC_COLLECT_TEST"])

# Only made-up keys, and no way to find real ones.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
ENV |= {
    "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION,
    "AWS_ENDPOINT_URL": f"http://127.0.0.1:{PORT}", "AWS_ENDPOINT_URL_S3_CONTROL": f"http://localhost:{PORT}",
    "AWS_EC2_METADATA_DISABLED": "true", "AWS_PAGER": "",
    "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
    "MOTO_IAM_LOAD_MANAGED_POLICIES": "true",  # with MOTO_ACCOUNT_ID, every role would be in that one account
    "MOTO_EC2_LOAD_DEFAULT_AMIS": "false",  # hundreds of images, each with a snapshot
}
os.environ.clear()
os.environ.update(ENV)
import boto3  # noqa: E402  (after the environment is clean)

EVERYTHING = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
NARROW = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::logs-of-the-shop/*"}]}


def trust(principal, action="sts:AssumeRole", **more):
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal, "Action": action, **more}]})


def build():
    """Make the faults, and beside each one something ordinary that must stay quiet."""
    made = {}
    s3, iam = boto3.client("s3"), boto3.client("iam")
    ec2, rds, trail = boto3.client("ec2"), boto3.client("rds"), boto3.client("cloudtrail")

    closed = dict.fromkeys(["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"], True)
    for bucket in ["logs-of-the-shop", "site-of-the-shop", "drop-of-the-shop", "half-of-the-shop"]:
        s3.create_bucket(Bucket=bucket)
    s3.put_public_access_block(Bucket="logs-of-the-shop", PublicAccessBlockConfiguration=closed)
    s3.put_bucket_policy(Bucket="site-of-the-shop", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::site-of-the-shop/*"}]}))
    s3.put_bucket_acl(Bucket="drop-of-the-shop", ACL="public-read-write")

    for user in ["ana", "robot", "boss"]:
        iam.create_user(UserName=user)
    iam.create_login_profile(UserName="ana", Password="Made-up-1-value!")
    iam.create_access_key(UserName="robot")
    iam.create_access_key(UserName="boss")
    iam.create_group(GroupName="admins")
    iam.add_user_to_group(GroupName="admins", UserName="boss")
    made["policy"] = iam.create_policy(PolicyName="all", PolicyDocument=json.dumps(EVERYTHING))["Policy"]["Arn"]
    iam.attach_group_policy(GroupName="admins", PolicyArn=made["policy"])
    made["narrow"] = iam.create_policy(PolicyName="narrow", PolicyDocument=json.dumps(NARROW))["Policy"]["Arn"]
    iam.attach_user_policy(UserName="robot", PolicyArn=made["narrow"])
    github = "arn:aws:iam::%s:oidc-provider/token.actions.githubusercontent.com" % ACCOUNT
    web = "sts:AssumeRoleWithWebIdentity"
    for role, document in {
        "open": trust({"AWS": "*"}),
        "partner": trust({"AWS": f"arn:aws:iam::{STRANGER}:root"}),
        "deploy": trust({"Federated": github}, web),
        "own": trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}),
        "deploy-right": trust({"Federated": github}, web, Condition={"StringLike": {"token.actions.githubusercontent.com:sub": "repo:shop/site:*"}}),
        "server": trust({"Service": "ec2.amazonaws.com"}),
        "mail": trust({"Service": "lambda.amazonaws.com"}),
    }.items():
        iam.create_role(RoleName=role, AssumeRolePolicyDocument=document)
    iam.create_user(UserName="helper")  # may make a key for the administrator
    iam.create_policy(PolicyName="keys", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": f"arn:aws:iam::{ACCOUNT}:user/boss"}]}))
    iam.attach_user_policy(UserName="helper", PolicyArn=f"arn:aws:iam::{ACCOUNT}:policy/keys")
    iam.put_role_policy(RoleName="own", PolicyName="all-inline", PolicyDocument=json.dumps(EVERYTHING))
    iam.attach_role_policy(RoleName="mail", PolicyArn=made["narrow"])
    iam.attach_role_policy(RoleName="server", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")

    group = ec2.create_security_group(GroupName="shop", Description="shop")["GroupId"]
    wide = ec2.create_security_group(GroupName="wide", Description="wide")["GroupId"]
    web_only = ec2.create_security_group(GroupName="web", Description="web")["GroupId"]
    made.update(group=group, wide=wide, web=web_only)
    everybody = [{"CidrIp": "0.0.0.0/0"}]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": everybody},
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": everybody}])
    ec2.authorize_security_group_ingress(GroupId=wide, IpPermissions=[{"IpProtocol": "-1", "IpRanges": everybody}])
    ec2.authorize_security_group_ingress(GroupId=web_only, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": everybody},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.7/32"}]}])
    image = ec2.register_image(Name="base", RootDeviceName="/dev/sda1")["ImageId"]
    run = dict(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro")
    made["old"] = ec2.run_instances(**run, SecurityGroupIds=[web_only], MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"})["Instances"][0]["InstanceId"]
    made["new"] = ec2.run_instances(**run, SecurityGroupIds=[web_only], MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"})["Instances"][0]["InstanceId"]
    made["image"] = ec2.create_image(InstanceId=made["new"], Name="shared-image")["ImageId"]
    ec2.modify_image_attribute(ImageId=made["image"], LaunchPermission={"Add": [{"Group": "all"}]})
    ec2.create_image(InstanceId=made["new"], Name="own-image")
    volume = ec2.create_volume(AvailabilityZone=REGION + "a", Size=1)["VolumeId"]
    made["snapshot"] = ec2.create_snapshot(VolumeId=volume)["SnapshotId"]
    ec2.modify_snapshot_attribute(SnapshotId=made["snapshot"], Attribute="createVolumePermission", OperationType="add", GroupNames=["all"])

    db = dict(Engine="postgres", DBInstanceClass="db.t3.micro", MasterUsername="shop", MasterUserPassword="made-up-value", AllocatedStorage=20)
    rds.create_db_instance(DBInstanceIdentifier="open-db", PubliclyAccessible=True, StorageEncrypted=False, **db)
    rds.create_db_instance(DBInstanceIdentifier="good-db", PubliclyAccessible=False, StorageEncrypted=True, **db)
    for name in ["shared-copy", "own-copy"]:
        rds.create_db_snapshot(DBInstanceIdentifier="open-db", DBSnapshotIdentifier=name)
    rds.modify_db_snapshot_attribute(DBSnapshotIdentifier="shared-copy", AttributeName="restore", ValuesToAdd=["all"])
    rds.create_db_cluster(DBClusterIdentifier="big", Engine="aurora-postgresql", MasterUsername="shop", MasterUserPassword="made-up-value")
    rds.create_db_cluster_snapshot(DBClusterIdentifier="big", DBClusterSnapshotIdentifier="shared-big")
    rds.modify_db_cluster_snapshot_attribute(DBClusterSnapshotIdentifier="shared-big", AttributeName="restore", ValuesToAdd=["all"])

    # The trail exists but was never started.
    trail.create_trail(Name="shop-trail", S3BucketName="logs-of-the-shop", IsMultiRegionTrail=True)

    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as z:
        z.writestr("main.py", "def run(event, context):\n    return 1\n")
    fn = boto3.client("lambda")
    fn.create_function(FunctionName="hook", Runtime="python3.12", Role=f"arn:aws:iam::{ACCOUNT}:role/mail", Handler="main.run", Code={"ZipFile": code.getvalue()})
    fn.add_permission(FunctionName="hook", StatementId="everybody", Action="lambda:InvokeFunction", Principal="*")
    fn.add_permission(FunctionName="hook", StatementId="bucket", Action="lambda:InvokeFunction", Principal="s3.amazonaws.com", SourceArn="arn:aws:s3:::logs-of-the-shop")
    fn.publish_version(FunctionName="hook")
    fn.create_alias(FunctionName="hook", Name="live", FunctionVersion="1")
    fn.create_function_url_config(FunctionName="hook", AuthType="NONE")

    boto3.client("eks").create_cluster(name="main", roleArn=f"arn:aws:iam::{ACCOUNT}:role/own", resourcesVpcConfig={
        "subnetIds": [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"][:2]], "endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]})
    return made


def scan(name, days=0, state="", port=PORT, base=None, **more):
    out = os.path.join(WORK, name + ".json")
    env = (base or ENV) | more | {"ONESEC_TEST_AWS_ENDPOINT": f"http://127.0.0.1:{port}", "ONESEC_TEST_AWS_OUT": out, "ONESEC_TEST_AWS_DAYS": str(days), "ONESEC_TEST_AWS_STATE": state}
    done = subprocess.run([TEST, "-test.run", "^TestAWSPostureAgainstAnImitation$", "-test.v"], env=env, capture_output=True, text=True, timeout=300)
    if done.returncode or not os.path.exists(out):
        raise RuntimeError(f"scan {name} failed: {(done.stdout + done.stderr)[-3000:]}")
    with open(out, encoding="utf-8") as f:
        result = json.load(f)
    result["text"] = json.dumps(result) + done.stdout + done.stderr
    result["Alerts"] = result["Alerts"] or []  # Go writes an empty list as null
    result["open"] = {(f["finding"], f["resource"]) for f in result["Status"]["open"]}
    result["checks"] = {c["finding"]: c for c in result["Status"]["checks"]}
    for finding, check in result["checks"].items():
        print(f"  {name}: {finding}: {check['result']} {check.get('refused_calls', '')} {check.get('failed_calls', '')}")
    return result


def write(name, document):
    with open(os.path.join(WORK, name), "w", encoding="utf-8") as f:
        f.write(document if isinstance(document, str) else json.dumps(document))


def aws(command, check_exit=True):
    """Run one printed command as a person would, with the real AWS CLI."""
    done = subprocess.run(shlex.split(command), env=ENV, cwd=WORK, capture_output=True, text=True, timeout=120)
    if check_exit and done.returncode:
        raise RuntimeError(f"{command}\nexited {done.returncode}: {done.stderr[-600:]}")
    return done


# What a person fills in. A key ID has at least 16 characters.
WORDS = {
    "YOUR_ROOT_KEY_ID": "AKIAMADEUPROOTKEY", "YOUR_KEY_ID": "AKIAMADEUPUSERKEY", "YOUR_ADDRESS": "203.0.113.7",
    "YOUR_NARROW_POLICY_ARN": f"arn:aws:iam::{ACCOUNT}:policy/narrow", "YOUR_BROAD_POLICY_ARN": f"arn:aws:iam::{ACCOUNT}:policy/keys", "FIRST_CODE": "123456", "NEXT_CODE": "654321",
    "YOUR_PLAIN_SNAPSHOT": "plain-copy", "YOUR_ENCRYPTED_SNAPSHOT": "closed-copy", "YOUR_NEW_DATABASE": "moved-db",
}


def fill(command, **own):
    for word, value in (own | {w: v for w, v in WORDS.items() if w not in own}).items():
        command = command.replace(word, value)
    return command


def body():
    if not aws("aws --version").stdout.startswith("aws-cli/2."):
        raise RuntimeError("this needs the AWS CLI in version 2")
    log = open(os.path.join(WORK, "moto.log"), "w", encoding="utf-8")
    server = subprocess.Popen([os.path.join(os.path.dirname(sys.executable), "moto_server"), "-H", "127.0.0.1", "-p", str(PORT)], env=ENV, stdout=log, stderr=log)
    try:
        def ready():
            try:
                return boto3.client("sts").get_caller_identity()["Account"]
            except Exception:  # noqa: BLE001
                return None
        if lib.wait(ready, 60) != ACCOUNT:
            raise RuntimeError("Moto did not start")
        log_files()
        several_accounts()
        made = build()
        rows(made)
    finally:
        server.terminate()
        server.wait(20)
        log.close()
        with open(log.name, encoding="utf-8") as f:
            print("last lines of Moto:\n" + f.read()[-1500:])


def log_files():
    """CloudTrail files in a bucket, put there with the AWS CLI and read by 1-SEC."""
    day, now = time.strftime("%Y/%m/%d", time.gmtime()), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    def record(name):
        return {"eventVersion": "1.08", "eventTime": now, "eventSource": "iam.amazonaws.com", "eventName": name, "awsRegion": REGION, "sourceIPAddress": "192.0.2.19", "eventID": name}
    with gzip.open(os.path.join(WORK, "trail.json.gz"), "wt", encoding="utf-8") as f:
        json.dump({"Records": [record("StopLogging"), record("CreateUser")]}, f)
    write("digest.json", {"digestStartTime": now})
    aws("aws s3 mb s3://made-up-trail")
    aws(f"aws s3 cp trail.json.gz 's3://made-up-trail/our logs/AWSLogs/{ACCOUNT}/CloudTrail/{REGION}/{day}/{ACCOUNT}_CloudTrail_{REGION}_x.json.gz'")
    aws(f"aws s3 cp digest.json 's3://made-up-trail/our logs/AWSLogs/{ACCOUNT}/CloudTrail-Digest/{REGION}/{day}/digest.json'")
    env = ENV | {"ONESEC_TEST_AWS_ENDPOINT": f"http://127.0.0.1:{PORT}", "ONESEC_TEST_AWS_LOGS": "s3://made-up-trail/our logs/"}
    done = subprocess.run([TEST, "-test.run", "^TestAWSLogsAgainstAnImitation$", "-test.v"], env=env, capture_output=True, text=True, timeout=120)
    lib.check("CloudTrail files are read from a bucket, each once", done.returncode == 0 and "--- PASS" in done.stdout, (done.stdout + done.stderr)[-1500:])
    aws("aws s3 rb --force s3://made-up-trail")  # the account check counts buckets


SHOP, LAB, CLOSED = "111111111111", "222222222222", "333333333333"


class Trust(http.server.BaseHTTPRequestHandler):
    """sts:AssumeRole that follows the trust policy of the role, as AWS does. Moto
    keeps the policy but lets everybody in. It also checks the signature with the
    AWS library for Python."""
    seen = []

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        form = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
        account, role = form["RoleArn"].split(":")[4], form["RoleArn"].rsplit("/", 1)[1]
        policy = client_of(account, "iam").get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"][0]
        signed = self.signature_is_right(body)
        good = signed and policy["Principal"]["AWS"] == f"arn:aws:iam::{ACCOUNT}:root" and \
            policy.get("Condition", {}).get("StringEquals", {}).get("sts:ExternalId") in (None, form.get("ExternalId"))
        Trust.seen.append((account, signed, good))
        if good:
            ask = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
            ask.request("POST", "/", body, {k: v for k, v in self.headers.items()})
            answer = ask.getresponse()
            status, data = answer.status, answer.read()
        else:
            status, data = 403, b'<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized</Message></Error></ErrorResponse>'
        self.send_response(status)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def signature_is_right(self, body):
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials
        sent = self.headers["Authorization"]
        names = sent.split("SignedHeaders=")[1].split(",")[0].split(";")
        request = AWSRequest("POST", f"https://{self.headers['Host']}/", {n: self.headers[n] for n in names}, body)
        request.context["timestamp"] = self.headers["X-Amz-Date"]
        auth = SigV4Auth(Credentials("testing", "testing"), "sts", self.headers["Host"].split(".")[1])
        return sent.endswith("Signature=" + auth.signature(auth.string_to_sign(request, auth.canonical_request(request)), request))


def client_of(account, service):
    keys = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{account}:role/made-by-the-test", RoleSessionName="test")["Credentials"]
    return boto3.client(service, aws_access_key_id=keys["AccessKeyId"], aws_secret_access_key=keys["SecretAccessKey"], aws_session_token=keys["SessionToken"])


def several_accounts():
    """Three accounts with one reader role each. The third wants another external ID."""
    words = {SHOP: "made-up-word-1", LAB: None, CLOSED: "made-up-word-3"}
    day, now = time.strftime("%Y/%m/%d", time.gmtime()), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for account, word in words.items():
        more = {"Condition": {"StringEquals": {"sts:ExternalId": word}}} if word else {}
        iam, s3 = client_of(account, "iam"), client_of(account, "s3")
        iam.create_role(RoleName="1sec-reader", AssumeRolePolicyDocument=trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, **more))
        iam.create_user(UserName="ana")  # the same name everywhere
        iam.create_login_profile(UserName="ana", Password="Made-up-1-value!")
        s3.create_bucket(Bucket=f"trail-of-{account}")
        record = {"eventVersion": "1.08", "eventTime": now, "eventSource": "iam.amazonaws.com", "eventName": "StopLogging", "awsRegion": REGION, "sourceIPAddress": "192.0.2.19", "eventID": account}
        s3.put_object(Bucket=f"trail-of-{account}", Key=f"AWSLogs/{account}/CloudTrail/{REGION}/{day}/a.json.gz", Body=gzip.compress(json.dumps({"Records": [record]}).encode()))
    s3.put_bucket_acl(Bucket=f"trail-of-{CLOSED}", ACL="public-read")
    client_of(LAB, "s3").put_bucket_acl(Bucket=f"trail-of-{LAB}", ACL="public-read-write")

    sts = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Trust)
    threading.Thread(target=sts.serve_forever, daemon=True).start()
    out = os.path.join(WORK, "accounts.json")
    roles = [{"ARN": f"arn:aws:iam::{a}:role/1sec-reader", "ExternalID": w} for a, w in {CLOSED: "a-wrong-word", SHOP: words[SHOP], LAB: ""}.items()]
    env = ENV | {"ONESEC_TEST_AWS_ENDPOINT": f"http://127.0.0.1:{PORT}", "ONESEC_TEST_AWS_STS": f"http://127.0.0.1:{sts.server_port}", "ONESEC_TEST_AWS_OUT": out, "ONESEC_TEST_AWS_ROLES": json.dumps(roles)}
    done = subprocess.run([TEST, "-test.run", "^TestAWSAccountsAgainstAnImitation$", "-test.v"], env=env, capture_output=True, text=True, timeout=300)
    sts.shutdown()
    if done.returncode or not os.path.exists(out):
        raise RuntimeError(f"the scan of several accounts failed: {(done.stdout + done.stderr)[-3000:]}")
    with open(out, encoding="utf-8") as f:
        text = f.read()
    got = json.loads(text)
    status = {s["account_id"]: s for s in got["Status"]}
    found = {a: {(f["finding"], f["resource"]) for f in s["open"]} for a, s in status.items()}
    lib.check("several accounts: each role is asked for with a right signature", Trust.seen and all(s for _, s, _ in Trust.seen) and {a for a, _, good in Trust.seen if good} == {SHOP, LAB}, sorted(set(Trust.seen)))
    lib.check("several accounts: both open ones are read", all(("user_without_mfa", "ana") in found[a] and ("root_without_mfa", a) in found[a] for a in (SHOP, LAB)), {a: len(f) for a, f in found.items()})
    lib.check("several accounts: a fault stays with its account", ("bucket_acl_public", f"trail-of-{LAB}") in found[LAB] and not any(f == "bucket_acl_public" for f, _ in found[SHOP]), "the open bucket")
    closed = status[CLOSED]
    lib.check("several accounts: the one that refuses is unknown, and not clean", closed["state"] == "fetch_failed" and "last_scan" not in closed and {c["result"] for c in closed["checks"]} == {"unknown"}
              and all(c["refused_calls"] == ["sts:AssumeRole"] for c in closed["checks"]), (closed["state"], len(closed["checks"])))
    alerts = [a for a in got["Alerts"] if "ana" in a.split(" in AWS account")[0]]
    lib.check("several accounts: the alerts name the account", len(alerts) == 2 and all(any(f"AWS account {a}" in text for text in alerts) for a in (SHOP, LAB)), alerts)
    lib.check("several accounts: log files of the open ones are read", got["States"] == {SHOP: "current", LAB: "current", CLOSED: "fetch_failed"} and got["Logs"] == {SHOP: ["StopLogging"], LAB: ["StopLogging"]}, (got["States"], got["Logs"]))
    everything = text + done.stdout + done.stderr
    lib.check("several accounts: no external ID is shown", "a-wrong-word" not in everything and words[SHOP] not in everything, "status, alerts and log")
    for account in words:  # the later checks count buckets
        s3 = client_of(account, "s3")
        for entry in s3.list_objects_v2(Bucket=f"trail-of-{account}")["Contents"]:
            s3.delete_object(Bucket=f"trail-of-{account}", Key=entry["Key"])
        s3.delete_bucket(Bucket=f"trail-of-{account}")


def rows(made):
    state = os.path.join(WORK, "state")
    first = scan("first", state=state)
    group, wide = made["group"], made["wide"]
    want = {
        ("root_without_mfa", ACCOUNT), ("account_public_access_block_incomplete", ACCOUNT),
        ("public_access_block_incomplete", "half-of-the-shop"), ("public_access_block_incomplete", "site-of-the-shop"), ("public_access_block_incomplete", "drop-of-the-shop"),
        ("bucket_policy_public", "site-of-the-shop"), ("bucket_acl_public", "drop-of-the-shop"),
        ("public_database", f"{REGION}/open-db"), ("database_unencrypted", f"{REGION}/open-db"),
        ("public_db_snapshot", f"{REGION}/shared-copy"), ("public_db_cluster_snapshot", f"{REGION}/shared-big"),
        ("public_disk_snapshot", made["snapshot"]), ("public_image", made["image"]),
        ("user_without_mfa", "ana"), ("admin_access_key", "boss"),
        ("admin_policy_custom", "policy/all"), ("admin_policy_custom", "role/own/all-inline"),
        ("open_ingress", f"{group}/22"), ("open_ingress", f"{group}/5432"), ("all_ports_open", wide),
        ("trail_not_logging", f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/shop-trail"),
        ("guardduty_off", REGION), ("guardduty_off", EMPTY_REGION), ("disk_encryption_default_off", REGION), ("disk_encryption_default_off", EMPTY_REGION),
        ("imdsv1_allowed", made["old"]),
        ("role_trusts_anyone", "role/open"), ("role_trusts_outside_account", f"role/partner/trusts/{STRANGER}"), ("role_trusts_any_github_repo", "role/deploy"),
        # Moto keeps one policy for a function with its versions and aliases. AWS keeps one for each.
        *(("public_function_policy", f"{REGION}/{name}/everybody") for name in ["hook", "hook:live", "hook:1"]),
        ("eks_public_endpoint", f"{REGION}/main"),
        ("weak_password_policy", ACCOUNT), ("admin_compute_role", "role/server"),
        ("rights_lead_to_admin", "user/helper"),
    }
    # Moto ignores the filter for shared snapshots and answers with all of them.
    seen = {f for f in first["open"] if f[0] != "public_disk_snapshot" or f[1] == made["snapshot"]}
    lib.check("every planted fault is found", want <= seen, sorted(want - seen) or f"{len(want)} faults")
    lib.check("nothing ordinary is reported", seen <= want, sorted(seen - want) or "no extra finding")
    lib.check("open ports nobody uses are Low", all(f["severity"] == "LOW" for f in first["Status"]["open"] if f["finding"] == "open_ingress"), "severity")
    lib.check("each alert carries AWS CLI commands", first["Alerts"] and all(a["Steps"][1].startswith("aws ") for a in first["Alerts"]), f"{len(first['Alerts'])} alerts")

    missing = first["checks"]["public_function_url"]
    lib.check("a call that Moto does not have is unknown and named", missing["result"] == "unknown" and "lambda:ListFunctionUrlConfigs" in missing.get("failed_calls", []) + missing.get("refused_calls", []), missing)

    again = scan("again", state=state)
    lib.check("a second scan repeats no alert", not again["Alerts"] and again["open"] == first["open"], f"{len(again['Alerts'])} alerts")

    # Old keys and passwords: the same account, seen a hundred days later.
    later = scan("later", days=100)
    want_old = {"unused_access_key", "unused_console_password"}
    lib.check("keys and passwords that nobody uses are found later", want_old <= {f[0] for f in later["open"]}, sorted({f[0] for f in later["open"]} & want_old))
    unused(later)
    sign_in(first)

    # The real AWS CLI accepts every command of the list. This checks names and
    # required values, and sends nothing.
    for name in ["YOUR_TRUST_POLICY.json", "YOUR_NARROW_POLICY.json", "YOUR_CLOUDTRAIL_BUCKET_POLICY.json"]:
        write(name, NARROW)
    # For these the CLI makes up a sample answer that it then refuses itself, so
    # only their names and options are checked here. fix() runs them for real.
    odd = ("aws iam list-access-keys", "aws iam create-access-key", "aws iam get-role", "aws lambda update-function-url-config")
    bad = []
    for finding, commands in first["Commands"].items():
        for command in commands:
            command = fill(command)
            if command.startswith("aws iam create-virtual-mfa-device"):
                continue  # it has no such option, and fix() runs it
            done = aws(command + " --generate-cli-skeleton " + ("input" if command.startswith(odd) else "output"), check_exit=False)
            # 252 is a command that the CLI does not understand.
            if done.returncode == 252 or "validation failed" in done.stderr or "Unknown options" in done.stderr:
                bad.append(f"{finding}: {command}: {done.stderr.strip()[-300:]}")
    lib.check("the AWS CLI accepts all printed commands", not bad, bad or f"{sum(map(len, first['Commands'].values()))} commands")

    fix(first, later, made)
    after = scan("after", state=state)
    compliance(first, after)
    left = after["open"]
    # No API switches on a second factor for the root user, and Moto answers with
    # every disk snapshot, shared or not.
    cannot = {("root_without_mfa", ACCOUNT)} | {f for f in left if f[0] == "public_disk_snapshot"}
    lib.check("after the printed commands the findings are gone", left <= cannot, sorted(left - cannot) or "all gone")
    resolved = {(f["finding"], f["resource"]) for f in after["Status"]["resolved"]}
    fixed = want - cannot
    lib.check("they are reported as resolved", fixed <= resolved, sorted(fixed - resolved) or f"{len(resolved)} resolved")
    groups = boto3.client("ec2").describe_snapshot_attribute(SnapshotId=made["snapshot"], Attribute="createVolumePermission")["CreateVolumePermissions"]
    lib.check("the disk snapshot is not shared any more", not groups, groups)
    late = scan("late-after", days=100)
    lib.check("unused keys and passwords are gone", not want_old & {f[0] for f in late["open"]}, "switched off")


class Answers(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, status, text, kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text if isinstance(text, bytes) else text.encode())


def serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def unused(later):
    """The report on used rights. Moto does not have it, so it comes from here."""
    days = 100
    alone = scan("unused-without-report", days=days, ONESEC_TEST_AWS_UNUSED="1")["checks"]["unused_rights"]
    lib.check("unused_rights without the report is unknown and names the call", alone["result"] == "unknown" and "iam:GenerateServiceLastAccessedDetails" in alone.get("failed_calls", []) + alone.get("refused_calls", []), alone)
    lib.check("without the setting the check is left out", "unused_rights" not in later["checks"], "later")
    # boss used nothing, own used one of three services, server used all of them.
    use = {"user/boss": {"s3": None, "ec2": 200, "iam": None}, "role/own": {"s3": 3, "ec2": 120, "iam": None}, "role/server": {"s3": 1, "ec2": 2, "iam": 3}}
    jobs, looked, asked = {}, {}, []

    class WithReport(Answers):
        def relay(self):
            data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            form = dict(urllib.parse.parse_qsl(data.decode(errors="replace"))) if self.command == "POST" else {}
            space = 'xmlns="https://iam.amazonaws.com/doc/2010-05-08/"'
            if form.get("Action") == "GenerateServiceLastAccessedDetails":
                job = str(uuid.uuid4())
                jobs[job] = form["Arn"].split(":", 5)[5]
                asked.append(jobs[job])
                return self.send(200, f"<GenerateServiceLastAccessedDetailsResponse {space}><GenerateServiceLastAccessedDetailsResult><JobId>{job}</JobId></GenerateServiceLastAccessedDetailsResult><ResponseMetadata><RequestId>x</RequestId></ResponseMetadata></GenerateServiceLastAccessedDetailsResponse>", "text/xml")
            if form.get("Action") == "GetServiceLastAccessedDetails":
                job = form["JobId"]
                looked[job] = looked.get(job, 0) + 1
                today = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
                stamp = lambda ago: (today - datetime.timedelta(days=ago)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
                rows = "".join(f"<member><ServiceName>{n}</ServiceName>" + (f"<LastAuthenticated>{stamp(ago)}</LastAuthenticated>" if ago else "") + f"<ServiceNamespace>{n}</ServiceNamespace><TotalAuthenticatedEntities>{1 if ago else 0}</TotalAuthenticatedEntities></member>"
                               for n, ago in use.get(jobs[job], {"s3": 1}).items())
                state = "COMPLETED" if looked[job] > 1 else "IN_PROGRESS"
                return self.send(200, f"<GetServiceLastAccessedDetailsResponse {space}><GetServiceLastAccessedDetailsResult><JobStatus>{state}</JobStatus><JobCreationDate>{stamp(0)}</JobCreationDate><JobCompletionDate>{stamp(0)}</JobCompletionDate>"
                                 f"<ServicesLastAccessed>{rows if looked[job] > 1 else ''}</ServicesLastAccessed><IsTruncated>false</IsTruncated></GetServiceLastAccessedDetailsResult><ResponseMetadata><RequestId>x</RequestId></ResponseMetadata></GetServiceLastAccessedDetailsResponse>", "text/xml")
            moto = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
            moto.request(self.command, self.path, body=data, headers=dict(self.headers.items()))
            answer = moto.getresponse()
            self.send(answer.status, answer.read(), answer.getheader("Content-Type") or "text/xml")
            moto.close()

        do_GET = do_POST = do_PUT = relay

    server, port = serve(WithReport)
    try:
        iam = boto3.client("iam", endpoint_url=f"http://127.0.0.1:{port}")
        job = iam.generate_service_last_accessed_details(Arn=f"arn:aws:iam::{ACCOUNT}:role/own")["JobId"]
        iam.get_service_last_accessed_details(JobId=job)
        report = iam.get_service_last_accessed_details(JobId=job)
        seen = {s["ServiceNamespace"]: "LastAuthenticated" in s for s in report["ServicesLastAccessed"]}
        lib.check("the AWS library for Python reads the same report", report["JobStatus"] == "COMPLETED" and seen == {"s3": True, "ec2": True, "iam": False}, seen)
        asked.clear()
        found = scan("unused", days=days, port=port, ONESEC_TEST_AWS_UNUSED="1")
    finally:
        server.shutdown()
    own = {f["resource"]: (f["severity"], f["detail"]) for f in found["Status"]["open"] if f["finding"] == "unused_rights"}
    lib.check("only users and roles with broad rights are asked about", sorted(asked) == sorted(use), asked)
    lib.check("who used nothing is Medium, who used one service of three is Low, who used all is quiet",
              set(own) == {"user/boss", "role/own"} and own["user/boss"][0] == "MEDIUM" and own["role/own"][0] == "LOW" and "only 1 of 3" in own["role/own"][1] and "s3" in own["role/own"][1], own)
    lib.check("the other findings are the same as without the setting", {f for f in found["open"] if f[0] != "unused_rights"} == later["open"], len(found["open"]))


def compliance(first, after):
    """What `1sec compliance` says about the same results, before and after the fix."""
    def report(status, code=200):
        class Engine(Answers):  # only hands over what the scan found
            def do_GET(self):
                reply = {"/api/v1/modules": {"modules": []}, "/api/v1/alerts": {"alerts": []}, "/api/v1/status": {"aws_posture": [status]}}
                self.send(code, json.dumps(reply.get(self.path.split("?")[0], {})), "application/json")
        server, port = serve(Engine)
        try:
            done = lib.sh(lib.BIN, "compliance", "--framework", "soc2", "--json", "--port", str(port), "--api-key", "made-up", env=ENV)
        finally:
            server.shutdown()
        return {line["id"]: line["settings"] for line in json.loads(done.stdout)["requirements"]}
    before, fixed, silent = report(first["Status"]), report(after["Status"]), report({}, 503)
    asks = {"CC6.1": {"user_without_mfa", "database_unencrypted", "bucket_policy_public"}, "CC6.6": {"open_ingress", "all_ports_open", "public_database"}, "CC7.1": {"imdsv1_allowed", "guardduty_off"}}
    for requirement, faults in asks.items():
        red, green = before[requirement][0], fixed[requirement][0]
        lib.check(f"{requirement} names the planted faults with the date, and not after the fix",
                  faults <= set(red["failed_checks"]) and red["checked_at"][:10] == time.strftime("%Y-%m-%d", time.gmtime()) and not faults & set(green["failed_checks"]) and green["pass"] > red["pass"], (red, green))
        lib.check(f"{requirement}: without the engine there is no result and no pass", silent[requirement] == [], silent[requirement])
    lib.check("a check that could not be made is unknown for CC6.1", before["CC6.1"][0]["unknown"] >= 1, before["CC6.1"][0]["unknown"])


def sign_in(first):
    """The same scan with the keys of a role, from each place that gives them."""
    sts, iam = boto3.client("sts"), boto3.client("iam")
    role = f"arn:aws:iam::{ACCOUNT}:role/reader"
    iam.create_role(RoleName="reader", AssumeRolePolicyDocument=trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}))
    iam.attach_role_policy(RoleName="reader", PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess")
    secrets, calls, old_service = [], [], [False]

    def new_keys():
        keys = sts.assume_role(RoleArn=role, RoleSessionName="machine")["Credentials"]
        secrets.extend([keys["AccessKeyId"], keys["SecretAccessKey"], keys["SessionToken"]])
        return keys

    class Keys(Answers):
        """The instance service (only with a session token) and the address for containers."""
        def give(self):
            # The first keys last an hour. Whoever comes later gets longer ones.
            hours = 1 if sum(c.endswith(("/reader", "/task")) for c in calls) < 1 else 4
            until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
            keys = new_keys()
            calls.append(f"GET {self.path}")
            self.send(200, json.dumps({"Code": "Success", "LastUpdated": until, "Type": "AWS-HMAC", "AccessKeyId": keys["AccessKeyId"], "SecretAccessKey": keys["SecretAccessKey"], "Token": keys["SessionToken"], "Expiration": until}), "application/json")

        def do_PUT(self):
            calls.append(f"PUT {self.path}")
            if old_service[0] or self.path != "/latest/api/token" or not 1 <= int(self.headers.get("X-aws-ec2-metadata-token-ttl-seconds") or 0) <= 21600:
                return self.send(403, "")
            self.send(200, "made-up-session")

        def do_GET(self):
            if self.path == "/task":
                return self.give() if self.headers.get("Authorization") == "made-up-pass" else self.send(401, "")
            if self.headers.get("X-aws-ec2-metadata-token") != "made-up-session":
                calls.append(f"GET {self.path} without a session")
                return self.send(401, "")
            if self.path == "/latest/meta-data/iam/security-credentials/":
                return self.send(200, "reader")
            return self.give() if self.path == "/latest/meta-data/iam/security-credentials/reader" else self.send(404, "")

    server, port = serve(Keys)
    bare = {k: v for k, v in ENV.items() if k not in {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_EC2_METADATA_DISABLED"}}
    stored = new_keys()
    write("credentials", f"[default]\naws_access_key_id = other\naws_secret_access_key = other\n\n[reader]\naws_access_key_id = {stored['AccessKeyId']}\naws_secret_access_key = {stored['SecretAccessKey']}\naws_session_token = {stored['SessionToken']}\n")
    write("token", "made.up.token")
    write("pass", "made-up-pass")
    secrets.extend(["made.up.token", "made-up-pass", "made-up-session"])
    at = f"http://127.0.0.1:{port}"
    ways = {
        "role of the instance": {"AWS_EC2_METADATA_SERVICE_ENDPOINT": at},
        "role of the container": {"AWS_CONTAINER_CREDENTIALS_FULL_URI": at + "/task", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": os.path.join(WORK, "pass")},
        "role with a token file": {"AWS_WEB_IDENTITY_TOKEN_FILE": os.path.join(WORK, "token"), "AWS_ROLE_ARN": role},
        "keys in a profile": {"AWS_PROFILE": "reader", "AWS_SHARED_CREDENTIALS_FILE": os.path.join(WORK, "credentials")},
    }
    try:
        today = scan("with-fixed-keys")  # the role of this test is new since the first scan
        for way, settings in ways.items():
            env = bare | settings
            who = subprocess.run([sys.executable, "-c", "import boto3; print(boto3.client('sts').get_caller_identity()['Arn'])"], env=env, capture_output=True, text=True, timeout=60)
            lib.check(f"{way}: the AWS library for Python signs in there too", "assumed-role/reader/" in who.stdout, who.stdout.strip() or who.stderr[-600:])
            calls.clear()
            twice = way in {"role of the instance", "role of the container"}
            got = scan(way.replace(" ", "-"), base=env, ONESEC_TEST_AWS_INSTANCE=at, ONESEC_TEST_AWS_LATER="120" if twice else "0")
            lib.check(f"{way}: the same findings as with fixed keys", got["open"] == today["open"] and got["Status"].get("sign_in") == way, (got["Status"].get("sign_in"), sorted(got["open"] ^ today["open"])))
            lib.check(f"{way}: no key or token is in the status, the alerts or the log", secrets and not [s for s in secrets if s in got["text"]], f"{len(secrets)} values looked for")
            if twice:
                lib.check(f"{way}: when the keys have ended, new ones are fetched", sum(c.endswith(("/reader", "/task")) for c in calls) == 2, calls)
        lib.check("the instance service is never asked without a session token", not [c for c in calls if "without" in c], "IMDSv2")
        calls.clear()
        old_service[0] = True
        done = subprocess.run([TEST, "-test.run", "^TestAWSPostureAgainstAnImitation$", "-test.v"], env=bare | {"ONESEC_TEST_AWS_ENDPOINT": f"http://127.0.0.1:{PORT}", "ONESEC_TEST_AWS_OUT": os.path.join(WORK, "none"), "ONESEC_TEST_AWS_INSTANCE": at}, capture_output=True, text=True, timeout=120)
        lib.check("an instance service without session tokens gives nothing, and no result is no pass", done.returncode != 0 and set(calls) == {"PUT /latest/api/token"}, calls)
    finally:
        server.shutdown()
        iam.detach_role_policy(RoleName="reader", PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess")
        iam.delete_role(RoleName="reader")


def fix(first, later, made):
    """Run the commands of each open finding. Only the words in capitals are filled in."""
    iam, ec2 = boto3.client("iam"), boto3.client("ec2")
    write("YOUR_TRUST_POLICY.json", trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}))
    keys = {u: iam.list_access_keys(UserName=u)["AccessKeyMetadata"][0]["AccessKeyId"] for u in ["robot", "boss"]}
    todo = [f for f in first["Status"]["open"] if f["finding"] != "root_without_mfa"]  # that is a step in the console
    order = list(first["checks"])  # a database loses its public address before it is copied
    todo.sort(key=lambda f: order.index(f["finding"]))
    todo += [f for f in later["Status"]["open"] if f["finding"] in {"unused_access_key", "unused_console_password"}]
    for finding in todo:
        kind, resource = finding["finding"], finding["resource"]
        if kind == "public_disk_snapshot" and resource != made["snapshot"]:
            continue
        if kind == "public_function_policy" and ":" in resource:
            continue  # in Moto the command for the function removes this statement too
        name, _, part = resource.partition("/")
        own = {"YOUR_KEY_ID": keys[name]} if name in keys else {}
        if kind in {"open_ingress", "all_ports_open"}:
            rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [name]}])["SecurityGroupRules"]
            own["YOUR_RULE_ID"] = " ".join(r["SecurityGroupRuleId"] for r in rules if not r["IsEgress"] and (not part or r["FromPort"] == int(part)))
        for command in finding["fix_commands"]:
            try:
                aws(fill(command, **own))
            except RuntimeError as error:
                lib.check(f"command for {kind} on {resource}", False, error)
        if kind == "database_unencrypted":  # the last step of the move is the reader's own
            boto3.client("rds").delete_db_instance(DBInstanceIdentifier="open-db", SkipFinalSnapshot=True)
    lib.check("the printed commands give the user a second factor", iam.list_mfa_devices(UserName="ana")["MFADevices"], "ana")
    states = {u: iam.list_access_keys(UserName=u)["AccessKeyMetadata"][0]["Status"] for u in keys}
    lib.check("the printed commands switch the keys off", set(states.values()) == {"Inactive"}, states)
    status = boto3.client("cloudtrail").get_trail_status(Name="shop-trail")
    lib.check("the printed command starts the trail", status["IsLogging"], status["IsLogging"])
    # The new trail of a real account records account changes by itself; Moto
    # has no default, so this runs the commands for the other two trail findings.
    arn = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/shop-trail"
    for kind in ["trail_misses_management_events", "trail_without_validation"]:
        for command in first["Commands"][kind]:
            aws(command.replace("sample-name", arn))
    # Moto cannot list function addresses, so the command is checked by its effect.
    fn = boto3.client("lambda")
    for command in first["Commands"]["public_function_url"]:
        aws(command.replace("sample-name", "hook").replace(" --qualifier sample-part", ""))
    lib.check("the printed command closes the function address", fn.get_function_url_config(FunctionName="hook")["AuthType"] == "AWS_IAM", "AuthType")


if __name__ == "__main__":
    lib.run_row("AWS account check against an imitation", body)
