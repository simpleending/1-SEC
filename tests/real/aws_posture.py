"""The AWS account check against Moto, an imitation of AWS, on a throwaway machine.

It builds an account with known faults, scans it with the code of 1-SEC, runs
the commands that the alerts print with the real AWS CLI, and scans again.
Moto (Apache-2.0) is pinned in moto-requirements.txt and is used only here.

An imitation is not a real account. What Moto does not do is listed below. For
the one call that it does not have, the script checks that 1-SEC says "unknown".
The Go test corrects two S3 answers of Moto that differ from the AWS
documentation (see likeS3 in awsposture_imitation_test.go).

Needs: a venv with moto-requirements.txt, the AWS CLI, the test binary of
internal/collect in ONESEC_COLLECT_TEST, and 123456789012.localhost in
/etc/hosts (the AWS CLI puts the account in front of the host for S3 Control).
No AWS account and no real key: everything stays on 127.0.0.1.
"""
import gzip
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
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
    "MOTO_ACCOUNT_ID": ACCOUNT, "MOTO_IAM_LOAD_MANAGED_POLICIES": "true",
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


def scan(name, days=0, state=""):
    out = os.path.join(WORK, name + ".json")
    env = ENV | {"ONESEC_TEST_AWS_ENDPOINT": f"http://127.0.0.1:{PORT}", "ONESEC_TEST_AWS_OUT": out, "ONESEC_TEST_AWS_DAYS": str(days), "ONESEC_TEST_AWS_STATE": state}
    done = subprocess.run([TEST, "-test.run", "^TestAWSPostureAgainstAnImitation$", "-test.v"], env=env, capture_output=True, text=True, timeout=300)
    if done.returncode or not os.path.exists(out):
        raise RuntimeError(f"scan {name} failed: {(done.stdout + done.stderr)[-3000:]}")
    with open(out, encoding="utf-8") as f:
        result = json.load(f)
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
