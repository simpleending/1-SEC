# Connect your own systems to 1-SEC

1-SEC uses API keys. You do not need a separate username/password login to open the dashboard, send events, or write an integration. Your applications can connect through HTTP, existing log collectors, or custom collector/module code.

The local open-source engine runs without a purchase or cloud connection. After purchasing hosted services, save the API key shown on the confirmation page and enter it at [1-sec.dev/dashboard](https://1-sec.dev/dashboard). That key accesses your hosted account; it does not automatically configure authentication on your own engine.

## Choose the right credential

| Credential | Purpose | Where it belongs |
| --- | --- | --- |
| Hosted key issued after purchase | Open the hosted dashboard and access permitted hosted APIs; an owner can enroll instances | Dashboard API-key field, or `Authorization: Bearer <key>` on `https://1-sec.dev/api/v1/...` |
| Dedicated hosted instance key | Report one engine's telemetry to your hosted account | `ONESEC_CLOUD_API_KEY` or `cloud.api_key`, paired with the enrolled `cloud.instance_id` |
| Local engine write key | Submit events and use supported management/response endpoints on your engine | Configure `ONESEC_API_KEY` or `server.api_keys`; send it to your engine in an authorization header |
| Local engine read-only key | Read status, schemas and alerts | Configure `server.read_only_keys`; it cannot submit events or change the engine |
| Individual sensor credential | Submit only its enrolled host and exact event scopes | Enroll through `/api/v1/sensors`; send the returned credential only to `POST /api/v1/events` over HTTPS |
| Embedded event-bus credential | Allow trusted collectors to publish locally | Default collectors discover the private instance credential; it is separate from HTTP API keys |

`GEMINI_API_KEY` is an optional model-provider credential, not a dashboard or local-engine access key. A key alone does not opt in; legacy Gemini requires an explicit `legacy_gemini: true`, one reviewed project credential, and a restart. Keep all keys in protected environment/configuration, never in public browser code, source control or query-string URLs. Use HTTPS for networked APIs and retain the engine's loopback bind unless deliberately configuring protected remote access.

### A key for each person, and a record of what they did

With `operators.enabled: true`, an administrator gives each person a key with a role. The key is shown once and ends after 90 days, or on a day that you choose within a year:

```bash
curl -X POST http://127.0.0.1:1780/api/v1/operators -H "Authorization: Bearer $ONESEC_API_KEY" \
  -d '{"id":"anna","role":"analyst"}'
```

| Role | May |
|---|---|
| `viewer` | See alerts and the state |
| `analyst` | Also handle alerts and incidents, and search events |
| `responder` | Also approve, block and undo |
| `sensor_manager` | See, and enroll sensors |
| `integration` | See, and send events |
| `administrator` | Everything |

`POST /api/v1/operators/anna/revoke` ends a key at once. When everybody has one, set `operators.require_named: true`, and shared keys stop working. [All calls](security-updates/2026-11-05-v0.4.31.md).

The optional `audit` record says who changed what, and sends it to `1sec audit-collector` on another computer. Each entry holds the hash of the one before, so a missing or changed one is noticed. It counts refused calls, and holds no keys. With `require_remote_ack: true` (the default), a change is refused while the other computer cannot be reached. [How to set it up](security-updates/2026-11-05-v0.4.32.md).

## Start a local engine with API access

Use `1sec setup` for guided configuration, or supply a strong random local write key before starting the engine. The shell examples below use Bash; set the same environment variable in your service or operating system when deploying.

```bash
export ONESEC_API_KEY='replace-with-your-random-engine-write-key'
1sec up
```

The engine API defaults to `http://127.0.0.1:1780`. In another terminal, set the same key for your client. This local key is selected by the engine operator; a purchased hosted key is not automatically accepted here. A keyless local read-only view does not permit event submission or management writes.

```bash
curl --fail-with-body -sS \
  -H "Authorization: Bearer $ONESEC_API_KEY" \
  'http://127.0.0.1:1780/api/v1/event-schemas?category=http'
```

The local API also accepts an `X-API-Key` header. Hosted examples use `Authorization: Bearer`.

## Send events from your application

For independently managed producers, enable [sensor identity and revocation](security-updates/2026-11-05-sensor-identity.md). Sensors receive ingest-only credentials instead of the full engine write key. Set `sensors.require_sensor_ingest: true` after migration to require them for HTTP events; the shared-key example below remains the compatibility mode. Broker credentials remain internal privileged credentials and must not be distributed to sensors.

Any language with an HTTP client can send a canonical `SecurityEvent` to the local engine. Use an event type from `/api/v1/event-schemas` and supply its required detail fields; the `type` determines which detectors receive the event. No 1-SEC SDK or login session is needed.

```bash
curl --fail-with-body -sS \
  -X POST 'http://127.0.0.1:1780/api/v1/events' \
  -H "Authorization: Bearer $ONESEC_API_KEY" \
  -H 'Content-Type: application/json' \
  --data '{
    "source": "my_app",
    "module": "external",
    "type": "http_request",
    "severity": "INFO",
    "summary": "Application request observed",
    "details": {"path": "/health", "method": "GET", "body": "hello"}
  }'
```

HTTP **202** with `status: "accepted"` means the event was queued for analysis. It is not an allow/deny decision or a guarantee that an alert will be raised. This benign example may produce no alert. Poll `GET /api/v1/alerts` with an authorized key to retrieve findings.

Python example using only the standard library:

```python
import json
import os
import uuid
from datetime import datetime, timezone
from urllib.request import Request, urlopen

event = {
    "id": str(uuid.uuid4()),
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "source": "my_app",
    "module": "external",
    "type": "http_request",
    "severity": "INFO",
    "summary": "Application request observed",
    "details": {"path": "/health", "method": "GET", "body": "hello"},
}
request = Request(
    "http://127.0.0.1:1780/api/v1/events",
    data=json.dumps(event).encode("utf-8"),
    headers={
        "Authorization": "Bearer " + os.environ["ONESEC_API_KEY"],
        "Content-Type": "application/json",
    },
    method="POST",
)
with urlopen(request, timeout=10) as response:
    print(response.status, json.load(response))
```

Create a fresh ID/timestamp for each independent observation. Use a UUID as the ID, or leave `id` out and use the one in the answer. An alert names the event that caused it only when that ID contains a UUID; other IDs are accepted, but no alert shows them. If retrying a delivery, reuse that observation's complete event, including ID and timestamp, so replay filtering can recognize it. A read-only key cannot call `POST /api/v1/events`.

### Send plain log lines

`POST /api/v1/events/lines` takes many log lines in one request, for programs such as Vector, Fluent Bit, Fluentd or `curl`:

```bash
curl -H "Authorization: Bearer $ONESEC_API_KEY" --data-binary @/var/log/auth.log http://127.0.0.1:1780/api/v1/events/lines
```

- **What it reads:** plain lines, syslog, one JSON record per line, or a JSON list. From JSON it takes the text in `log`, `message`, `MESSAGE`, `msg` or `line`, and the computer and program beside it. The lines are judged like those of the syslog receiver.
- **Cloud records:** add `?format=json` for CloudTrail and the other formats of the [`json` collector](#cloud-and-kubernetes-audit-logs). Without it, a line that looks like such a record stays plain text, because any program can write one.
- **Limits:** 1 MiB and 5,000 lines in a request, no compression. The answer counts `accepted` and `skipped` lines. After a 503 the answer says how many lines were taken; sending all of them again repeats those.
- **Vector:** its usual batches are larger than the limit, so set `batch`. The key stands alone in the file `/etc/vector/keys/onesec`:

  ```yaml
  secret:
    keys: {type: directory, path: /etc/vector/keys}
  sinks:
    onesec:
      type: http
      inputs: [auth]          # the name of your source
      uri: http://127.0.0.1:1780/api/v1/events/lines
      auth: {strategy: bearer, token: "SECRET[keys.onesec]"}
      encoding: {codec: json}
      batch: {max_bytes: 900000, max_events: 5000}
  ```

- **Fluent Bit:** use its `http` output, with the key in the environment:

  ```yaml
  pipeline:
    outputs:
      - name: http
        match: "*"
        host: 127.0.0.1
        port: 1780
        uri: /api/v1/events/lines
        format: json_lines
        header:
          - Authorization Bearer ${ONESEC_API_KEY}
  ```

- **Key:** it needs a write key or an operator with the role `integration`. Alerts from these lines never block anything by themselves. Use TLS when the sender is another computer.

## Connect existing logs or write a collector

Without your own settings, `1sec up` already reads sign-ins and NGINX requests where it can. With your own settings only the listed sources are read. To run file collectors inside the engine, add them to the YAML used by `1sec up --config /path/to/1sec.yaml`:

```yaml
collectors:
  enabled: true
  sources:
    - type: nginx
      log_path: /var/log/nginx/access.log
    - type: auth
      log_path: /var/log/auth.log
```

The engine tails new records from the configured files. Supported types are `nginx`, `haproxy`, `iis` (see [Web sites and APIs](web-and-api.md#read-the-logs-of-your-web-server)), `auth` (`authlog`, also for [databases, mail, VPN and FTP](#sign-ins-of-databases-mail-vpn-and-ftp-servers)), [`journald`](#sign-ins-from-the-systemd-journal), `windows_signins` (only the sign-ins in the Windows Security log; needs administrator rights and no `log_path`), [`windows_events`](#the-event-logs-of-windows) (the other Windows logs too), [`macos_signins`](#ssh-sign-ins-on-a-mac), `pfsense`, `json` (`jsonlog`), `falco`, `tetragon`, `sysmon`, `wazuh`, `osquery`, [`okta`](optional-checks.md#follow-okta-sign-ins-and-sessions), [`keycloak`](identity.md#keycloak), [`entra`](identity.md#microsoft-entra-id), [`office365`](identity.md#microsoft-365), [`mail`](#read-mail-from-a-folder), and the optional `github` collector. The GitHub collector requires a repository in `log_path`, an Actions read token in `GITHUB_TOKEN`, and network access. File sources must exist and be readable when the engine starts.

For AWS console sign-ins, use CloudTrail records (see [Cloud and Kubernetes audit logs](#cloud-and-kubernetes-audit-logs)). For the supported AWS sign-in services, the collector reads the reported `responseElements.ConsoleLogin` result; a missing or contradictory result stays unclassified. Confirmed results carry `auth_scope: aws_console` and, when supplied, the principal ARN as `username`. These are observations of a remote account, not proof of an application login or permission to take local host action. The collector does not verify AWS log integrity or turn on CloudTrail data events; a console sign-in alone does not show whether a workload credential was used.

### Cloud and Kubernetes audit logs

The `json` collector recognizes each record by its fields. One file may hold different kinds.

| Record | Forms that are read | Tested on |
|---|---|---|
| AWS CloudTrail | One record per line, and delivered files `{"Records":[...]}`, also `.gz` | Real records, one per line. The file form on AWS's documented form |
| AWS GuardDuty and Security Hub findings | Exported findings, `GetFindings` answers, EventBridge events | Documented samples |
| Azure Activity Log | The form for storage accounts and Event Hubs, and the form of the API and `az` | Documented samples |
| [Microsoft Entra](identity.md#microsoft-entra-id) sign-in and audit logs | Azure diagnostic settings, or records of Microsoft Graph | Documented fields only. Microsoft shows no full example of the stored record |
| [Microsoft 365](identity.md#microsoft-365) audit log | Records of the Management Activity API, and the answers of `Search-UnifiedAuditLog` | Documented fields and samples only |
| Google Cloud audit logs, Workspace sign-ins | `LogEntry` with `protoPayload` | Documented samples |
| Kubernetes audit log | Lines of the log file, and the webhook's `EventList` | Documented samples. `tests/real/k8s_audit.py` checks it on a real cluster |
| AKS `kube-audit`, GKE `k8s.io` | The same records inside Azure's or Google's record | Partly documented. Check that events arrive |

```yaml
    - type: json
      log_path: /var/log/kubernetes/kube-apiserver-audit.log
    - type: json                      # files that arrive complete
      log_path: /data/trail/AWSLogs/*/CloudTrail/*/*/*/*/*.json.gz
    - type: json
      log_path: /data/azure/*.json
      whole_files: true               # only needed when the name does not end in .gz
```

Your own copy job or log shipper brings these files. For AWS, 1-SEC can also fetch them [from the bucket](#cloudtrail-files-in-an-s3-bucket).

**Files that arrive complete.** With a name that ends in `.gz`, or with `whole_files: true`, each file is read once from start to end, after it did not change for about 5 seconds. When a file grows later, as Azure's hourly `PT1H.json` does, only the new records are read. A file with another beginning counts as a new one. Files that are there when the engine starts are not read, so files that arrive while it is stopped are missed. What is added to them later is read if they changed in the last 2 hours (the newest 200 files, up to 1 GiB). An older file that grows is read in full. Each `*` stands for one folder. A change of these settings needs a restart.

**Limits.** 50,000 records in one line or file, 1 MiB for each record, 64 MiB for a packed file, 256 MiB of text in a file, and 50,000 files in the pattern. What is left out is counted as `records_left_out` and `files_left_out` in `GET /api/v1/status` and shown in the detailed dashboard.

#### Sign in to AWS

1-SEC looks for a way to sign in at these places, in this order, and takes the first one that is set up:

| Place | How it is set up |
|---|---|
| Keys in the environment | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` for temporary keys |
| A role with a token file | `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`. EKS sets both in a pod whose service account has a role |
| Keys in a profile | `~/.aws/credentials`, or the file in `AWS_SHARED_CREDENTIALS_FILE`. `AWS_PROFILE` names the profile |
| The role of the container | ECS, Fargate and EKS Pod Identity set the address themselves |
| The role of the instance | Nothing to set. 1-SEC asks the service inside an EC2 machine, and only with a session token (IMDSv2) |

A role is better than fixed keys: nothing has to be stored, and its keys end after some hours. 1-SEC gets new ones five minutes before that, without a restart. The status and `1sec check --aws` say which way was used. Keys and tokens are in no setting, log, alert or status.

- A place that is set up but does not work is an error. The next one is not tried, because that could be another account.
- Profiles that sign in through a browser (SSO), another program or another profile are not read.
- In a container on EC2 the instance service answers only when the machine allows one more network step (`http-put-response-hop-limit 2`). `AWS_EC2_METADATA_DISABLED=true` keeps 1-SEC from asking it.
- The address for a container can only be on the same computer. The proxy settings are not used for it.
- To read other accounts, name a role in each: for [their settings](optional-checks.md#read-several-accounts) and for [their log files](#cloudtrail-files-in-an-s3-bucket).
- **Tested** against an imitation of AWS and of the two services for keys, which the AWS library for Python also accepted. Not tried with a real account.

#### CloudTrail files in an S3 bucket

```yaml
    - type: aws_s3
      log_path: s3://my-trail-bucket/AWSLogs/
      region: eu-west-1               # where the bucket is
```

1-SEC needs a way to [sign in to AWS](#sign-in-to-aws). The identity needs `s3:ListBucket` on the bucket, `s3:GetObject` on the files, and `kms:Decrypt` if a KMS key of your own protects them. 1-SEC changes nothing in the bucket.

When the bucket is in another account, or each account has its own, name a role that may read it. `{account}` stands for the number in the ARN of each role:

```yaml
    - type: aws_s3
      log_path: s3://trail-of-{account}/AWSLogs/
      region: eu-west-1
      roles:
        - {arn: "arn:aws:iam::111111111111:role/1sec-logs", external_id: "a-long-word-of-your-own"}
        - {arn: "arn:aws:iam::222222222222:role/1sec-logs"}
```

Then only these roles are used. An account that refuses does not stop the others: 1-SEC names it in its log at once, and in an alert after an hour. For one bucket that collects the files of a whole organization, one role is enough. The [trust policy](optional-checks.md#read-several-accounts) is the same as for the account check. All buckets of one source have to be in one region.

- **What is read:** the files of CloudTrail and GuardDuty, for all accounts and regions below the folder. Flow logs, checksums (`CloudTrail-Digest`), and the logs of load balancers, WAF and DNS are left out.
- **When:** every 5 minutes, which is about as often as CloudTrail delivers. A new account or region is found within an hour.
- **After a stop:** reading goes on where it ended, for up to 7 days. On the first start, only files of the last 15 minutes are read.
- **Costs:** each look makes one or two list requests for each account and region. For one account with 17 regions these are about 180,000 requests a month, which AWS charges for. Name a smaller folder to make fewer.
- **Limits:** 2,000 folders of accounts and regions, 50,000 records and 64 MiB in a packed file. A damaged file is skipped with a warning in the log. If a right is missing, 1-SEC waits at that file and tells you after an hour.
- **Tested** with the real AWS command line against an imitation of S3, not with a real account. China and GovCloud are not supported.

**What the alerts mean.**

- A refused call is an attempt. It is kept as an event and raises no alert about a change.
- A finding of GuardDuty, Security Hub or Defender for Cloud is shown as reported by that tool, with its severity. 1-SEC did not check it. Samples and closed findings raise no alert. The same finding raises one alert in 7 days, and another when it gets more serious.
- None of these records triggers a local response, with any preset.
- Azure writes what was asked for only in the first record of an operation, with the status `Start`. Send all records, not only those with `Success`. Without the first one the alert says that the contents are unknown: Medium for roles, Low for firewall rules and storage containers. 1-SEC keeps up to 1,024 open operations for a day, and forgets them when it restarts.
- Every activation of an administrator role through Privileged Identity Management raises a High alert, and a GKE node that reads 20 secrets a Medium one. Both are usually normal work.

**Kubernetes.** The API server writes this log only with an [audit policy](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/). 1-SEC needs the level `Request` for changes, because the level `Metadata` does not say which rights were given. [`k8s-audit-policy.yaml`](../tests/real/k8s-audit-policy.yaml) is an example; leave out its first rule. Without the contents the alert says that they are unknown.

| What happened | Alert |
|---|---|
| A caller without an account got an answer | High, Critical for changes, secrets and commands. Health, version and sign-in keys stay quiet |
| `cluster-admin` given | Critical for everybody, High for a `default` service account, otherwise Medium. Low inside one namespace |
| Any other rights given to everybody | High without an account, Medium for all accounts with `view`, `edit` or `admin`, otherwise Low |
| A role that can do everything or raise its own rights | Medium, Low inside one namespace |
| A privileged pod, or one with access to its computer | Medium, High when a `default` service account made it |
| A command or session in a container | Medium in `kube-system` or from a program of another namespace, otherwise Low. High for calls around the API server's rules (`nodes/proxy`) |
| All secrets of the cluster read at once, or 20 different ones in an hour | Medium, High for a `default` service account. Low for a named service account that lists all |
| A network policy deleted or opened to everyone | Medium |
| A client certificate approved for a `system:` name | High |

The controllers of Kubernetes stay quiet by their exact names, and only together with a second fact, such as a workload that was already checked. A name can be borrowed with a stolen token or a certificate. Argo CD and Flux in their usual namespaces are shown as Low, except for High and Critical findings. Name your own deployment tool like this:

```yaml
modules:
  cloud_posture:
    settings:
      cluster_deploy_accounts: ["system:serviceaccount:ci:deployer"]
```

Whoever controls such an account gets the same lower severity, so list only accounts that nobody else can use.

Passwords are removed before a record is stored: the contents of secrets and config maps, environment values, arguments of commands and tokens.

**Not covered:** the CloudWatch envelope of Amazon EKS audit logs (write the plain audit record to the file), Azure Key Vault access logs, Amazon Security Lake (OCSF), tokens made for service accounts, and an audit policy that leaves out the stage `ResponseComplete`. Changes of AWS security groups are seen by [`aws_posture`](optional-checks.md), not in CloudTrail.

### Sign-ins from the systemd journal

Recent Debian, Fedora and others keep sign-ins only in the systemd journal, so `/var/log/auth.log` does not exist. On Linux, use:

```yaml
collectors:
  enabled: true
  sources:
    - type: journald     # no log_path
```

`1sec up` without your own settings does this by itself when there is no `/var/log/auth.log` or `/var/log/secure` and it may read the journal.

- **Rights:** run as root, or add the service user to the group `systemd-journal`. `journalctl` must be in `/usr/bin` or `/bin`.
- **What is read:** records of the `auth` and `authpriv` facilities, which are what `auth.log` receives. Used are SSH, `sudo`, `su`, `login`, `gdm`, `sddm`, `lightdm`, and the programs that change accounts (`useradd`, `usermod`, `userdel`, `passwd`, `chpasswd`, `gpasswd` and `chsh`). Each record gives the same event as its line in `auth.log`.
- **Who wrote it:** any user can write a record that claims to be `sshd`. 1-SEC trusts only the fields that the journal sets itself (`_COMM`, `_EXE`, `_UID`, `_CAP_EFFECTIVE`). The program must be in a system folder, and `sshd` and `login` must run as root. The rest are counted as unconfirmed lines and logged.
- **Limits:** a program that ends before the journal looks at it has no such fields, and its record is not read. A local user with some effort can still write false `sudo` or `su` records, but not an SSH sign-in. Programs in other folders, such as on NixOS, are not trusted. Messages over 4 KB are skipped.
- **Restarts:** the engine saves its place in `collectors.state_dir`, or in `collectors` inside `bus.data_dir`, and continues there. After a crash, records of about the last second can repeat. A record older than 10 minutes is shown with its time in `logged_at` and never blocks an address. Records that the journal has already removed are lost.

**Databases, mail, VPN and FTP.** To read the sign-ins of these servers from the journal too, name them:

```yaml
    - type: journald
      programs: [postfix, dovecot, mysql]   # also postgresql, openvpn, vsftpd, proftpd
```

They raise the same alerts as from [their log files](#sign-ins-of-databases-mail-vpn-and-ftp-servers), and the same limits apply. This is off until you name a server.

- **Is it in the journal?** Dovecot, Postfix and OpenVPN (started by systemd) are, without any change. So is MariaDB on Debian. Others write into a file of their own until you change that: PostgreSQL needs `log_destination = 'syslog'`, vsftpd `syslog_enable=YES`, ProFTPD no `SystemLog` line, and MariaDB and MySQL no `log_error` line. If a server writes to both places, read only one of them, or each sign-in counts twice.
- **Who wrote it:** the program must be in its usual system folder and run as root or as the account of that server, such as `postfix`. What another user writes in its name is not used.
- **Not read:** servers in containers. Use [their logs](#logs-of-docker-containers).
- **Tested** on Debian and Fedora with the real servers, MariaDB in place of MySQL (`tests/real/out_journal.py servers`).

### SSH sign-ins on a Mac

macOS keeps the sign-ins of its SSH server (Remote Login) in its own log and in no file. This source follows that log:

```yaml
collectors:
  enabled: true
  sources:
    - type: macos_signins
```

It is off until you add it, and the engine needs root: start it with `sudo`, or as a [service](service.md). It raises the same alerts as the SSH sign-ins of Linux.

- **Read:** wrong and accepted passwords, codes and keys over SSH, with name and address.
- **Not read:** `sudo`, because macOS does not write down a wrong password there, sign-ins at the screen, and Screen Sharing.
- **Who wrote it:** every program can write into this log. 1-SEC uses only records of Apple's SSH server that runs as root, as macOS itself notes it.
- **Restarts:** the engine saves its place as for the journal and then reads what was written meanwhile, at most one day. macOS removes these records by itself, sometimes sooner.
- **Tested** with real SSH sign-ins on macOS 15 and macOS 26 (`tests/real/mac_signins.py`).

### Logs of Docker containers

Name the containers, and the source reads what they print instead of a file:

```yaml
    - type: nginx
      containers: [shop-web-*]
    - type: auth                       # for example a PostgreSQL container
      containers: [shop-db-1]
      # log_path: /data/docker/containers    # only if Docker keeps its files elsewhere
```

- **Types:** `nginx`, `haproxy`, `auth` and `json`. The line that the container prints must have the format of that type. The official nginx image does this by default. An SSH server that prints to its container (`sshd -e`) leaves its own name out, so its sign-ins count without an address.
- **Names:** as in `docker ps`, with `*` for any text. `["*"]` reads all containers. Choose narrow names, because every chosen container can write whatever it wants into its log, also false addresses.
- **Alerts** show the container in the source, for example `collector:nginx:shop-web-1`.
- **New containers** are found within about two seconds and read from their first line. Rotation by Docker (`max-size`) is followed. What a container prints while 1-SEC is stopped is not read later.
- **Rights:** the log files in `/var/lib/docker/containers` belong to root, so 1-SEC needs these rights on the host. It does not use the Docker socket. When 1-SEC itself runs in a container, give it that folder with `-v /var/lib/docker/containers:/var/lib/docker/containers:ro`. It also holds the settings of all containers, with their passwords.
- **Log driver:** only `json-file`, which is the default of Docker. `local`, `journald` and the others are not read. Docker Desktop on Windows and macOS keeps the files in its own virtual machine, where 1-SEC cannot read them.
- **Limits:** 200 containers for each source, and 1 MiB for a line. If a container is missing, has another log driver or is over the limit, the source shows as not read in `1sec status`, and the log of 1-SEC says why.
- **Addresses:** in some networks Docker puts its own gateway, such as `172.17.0.1`, in place of the visitor. Then the log does not hold the real address, and neither does 1-SEC.

### Sign-ins of databases, mail, VPN and FTP servers

The `auth` source also reads the logs of these servers. Point it at the file:

```yaml
    - type: auth
      log_path: /var/log/mail.log                            # Dovecot and Postfix
    - type: auth
      log_path: /var/log/postgresql/postgresql-17-main.log
```

Refused and accepted sign-ins then raise the same alerts as those of SSH: guessing, spraying, and a success after guessing. The same lines are read by the [syslog receiver](network-logs.md#logs-of-other-servers-by-syslog) and by [`/events/lines`](#send-plain-log-lines).

| Server | File | What it must write | Refused | Accepted |
|---|---|---|---|---|
| PostgreSQL | Its own log | `log_connections = on`. Without it there is no address and no accepted sign-in. `log_line_prefix` must begin with the time and `[%p]`, as the default does | Yes | Yes |
| MySQL | `error.log` | `log_error_verbosity = 3` | Yes | No. The free edition does not write them there |
| MariaDB | `error.log`, or the file of its `server_audit` plugin. Use one of them, or each refusal counts twice | Nothing to change for the first. `server_audit_events = CONNECT` for the second | Yes | Only with the plugin |
| Dovecot | `mail.log`, or its own `log_path` | Nothing to change | Yes | Yes |
| Postfix (SASL) | `mail.log` | Nothing to change. Older versions leave the name out of a refusal | Yes | When a message is sent |
| OpenVPN | Syslog, or its own `log` file | `verb 3` | Yes, without the name | Yes |
| vsftpd | `vsftpd.log` | `xferlog_enable=YES` and `xferlog_std_format=NO`, or `syslog_enable=YES` | Yes | Yes |
| ProFTPD | `proftpd.log` | Nothing to change | Yes | Yes |

- **Names that are typed to mislead:** whoever tries to sign in chooses the name in the line. When a line can be read in two ways, it counts as a refused sign-in without a name and, if that is not certain either, without an address. MariaDB also writes line breaks in a name as they are, so a name can look like a complete line about somebody else. For this reason sign-ins at MySQL and MariaDB raise alerts, but 1-SEC never blocks an address because of them.
- **Addresses only:** when a server writes the name of a computer in place of its address, no address is shown, because the owner of the address chooses that name. Set `skip_name_resolve` in MySQL and MariaDB, and leave `log_hostname` off in PostgreSQL.
- **English only:** PostgreSQL can translate its messages (`lc_messages`). Other languages are not read.
- **Who may write there:** a person who may run SQL or write to the log of the computer can write a false line.
- **Two records of one sign-in:** PAM writes refused sign-ins to `auth.log` too. If you read both files, such a refusal counts twice.
- **In the systemd journal:** name the server at the [`journald` source](#sign-ins-from-the-systemd-journal).
- **Not read:** the CSV and JSON logs of PostgreSQL, and WireGuard, which writes no sign-ins.
- **Tested** with lines from the documentation and the source code of each server. `tests/real/server_signins.py` checks PostgreSQL, MySQL, MariaDB, Dovecot, Postfix and OpenVPN with the real programs.

### The event logs of Windows

1-SEC can read the logs that Windows writes itself. No other program is needed. It is off until you add it:

```yaml
collectors:
  enabled: true
  sources:
    - type: windows_events     # no log_path
      # groups: [powershell, services, tasks, defender]   # only some of them
```

Use one `windows_events` source, and remove a `windows_signins` source, because the new one reads the same records. Settings are read at start, so a change needs a restart. On Linux and macOS the engine refuses this type with an error.

| Group | What is read | What Windows needs |
|---|---|---|
| `signins` | Sign-ins and refused sign-ins (4624, 4625) | On by default |
| `powershell` | The text of scripts that run (4104), for PowerShell 5.1 and 7 | Windows records suspicious scripts by itself. For all of them turn on "PowerShell Script Block Logging" |
| `processes` | Started programs (4688). The [process check](optional-checks.md#short-programs-on-windows) reads the same records by itself, and then this group adds nothing | "Audit Process Creation", and "Include command line in process creation events" |
| `services` | New services and drivers (7045, 4697) | On by default |
| `tasks` | New and changed scheduled tasks (4698, 4702, 106, 140) | "Audit Other Object Access Events", or the TaskScheduler log turned on |
| `logs` | Erased logs and reduced auditing (1102, 104, 4719) | On by default |
| `accounts` | New, changed and locked accounts, new passwords, new group members | On by default for most records |
| `kerberos` | Tickets and failed sign-ins (4768, 4769, 4771), also old ones with NTLM (4776) | A domain controller with Kerberos auditing |
| `directory` | Copies of the password hashes of a domain (4662) | A domain controller with "Audit Directory Service Access" |
| `defender` | What Microsoft Defender found or blocked, and protection that was switched off or got an exception | On by default |
| `remote_desktop` | Remote Desktop sessions (21, 25) | On by default |
| `sysmon` | The Sysmon log, and from the System log only that Windows shuts down (13, 109, 1074, 6006) | Sysmon installed |
| `shares` | Files written over the network (5145). Not read unless you name it, because a file server writes very many | "Audit Detailed File Share" |
| `sqlserver` | Refused sign-ins at Microsoft SQL Server (18456, 18470, 18486), and accepted ones (18453, 18454). Not read unless you name it | Refused ones are on by default. For accepted ones, choose "Both failed and successful logins" in the server properties |

- **Rights:** the Security log needs administrator rights. Without them the other logs are still read, and `1sec status` says `no rights`.
- **Status:** `1sec status` shows each log: read, turned off, not installed or not readable. It also names groups for which Windows writes nothing because auditing is off. 1-SEC never changes a log. It changes the auditing policy only for program starts, and only if you ask for it with [`1sec service install --full`](service.md#windows-every-program-start).
- **Restarts:** the place in each log is saved in `collectors.state_dir`, or in `collectors` inside `bus.data_dir`. Records written while the engine was stopped are read later, at most 200,000 per log. A record older than 10 minutes carries its time in `logged_at`. The first start reads only new records.
- **Gaps:** when a log was erased or overwritten before it was read, the status and the engine log say so, also while the engine runs. A log counts records of all kinds, so the number of missing records is the highest it can be.
- **A log that is turned off** while 1-SEC reads it raises one alert, because attackers do this. A log that was already off at the start is only shown in the status.
- **Responses:** these events raise alerts, but never start a response on this computer by themselves.
- **Secrets:** the text of a script stays in the reader. Only the name of the rule and a short part without known forms of passwords go on. Command lines, registry values and commands that Defender found are stored in the same way.
- **Addresses of account changes:** the address comes from the sign-in of the person. For a session that began before the engine the log gives no address, so the alert has none, and a new password set by an administrator is then Medium.
- **SQL Server:** guessed passwords raise the same alerts as for other servers. To keep the usual groups, name them all beside `sqlserver`. Every program on the computer may write a false record into the Application log, and the name in a record is what somebody typed.
- **Domain controllers:** 1-SEC knows only the controller whose own log it reads. Any other computer account that copies the password hashes is reported once as Medium, also when it is a real second controller. A name in a record or in DNS is not accepted as proof, because an attacker can write one.
- **Sysmon stopped:** the record does not say why. When Windows was told to shut down within five minutes of it, the alert is Low, else Medium. It was not tested whether Sysmon writes this record at every shutdown, and somebody with administrator rights can write a false shutdown record.

What it does not do: a task that starts a COM handler is not judged, because its record has only the number of the handler and no command. 1-SEC judges scripts by known signs, so a new or well hidden script can pass. An attacker with administrator rights can stop logging. Short-lived tasks from the TaskScheduler log can be gone before their command is read, and the alert then says that the command is unknown. When a command and its effect are logged far apart, or only by different parts of 1-SEC, two alerts can appear for one action. `1sec collect windows_events` in a separate process checks command lines after secrets were removed, so prefer `1sec up`.

### Read mail from a folder

The mail checks of Deepfake Shield work on stored mail. To look at messages once, without an engine:

```
1sec check mail suspicious.eml --server mx.company.example
1sec check mail /var/vmail/anna/Maildir
```

It reads `.eml` and MBOX files, a Maildir, or a folder of them. For each message it shows the sender, whether your own mail server could confirm the sender, and the reasons for a finding. The exit code is 1 when something needs a look.

To follow new mail:

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors     # so that a restart goes on where it stopped
  sources:
    - {type: mail, log_path: /var/vmail/archive/Maildir}
modules:
  deepfake_shield:
    settings:
      mail:
        servers: [mx.company.example]
        own_domains: [company.example]
```

- **Which folder:** one Maildir, or a folder that another program fills with `.eml` files. Its subfolders are not followed. Most mail servers can copy all incoming mail to one archive mailbox. Tell the staff if you do this, because the law may ask for it.
- **Only reading:** no message is changed, moved, opened from the network or deleted. Nothing in it is run. The engine needs read rights only.
- **Who sent it:** set `servers` to the names of your own mail servers, as they stand at the start of their `Authentication-Results` lines. Everybody can write such a line, so lines of other servers do not count. Your server must remove lines that arrive with its own name, as RFC 8601 asks. For Exchange Online, write `outlook.com`. Without this setting, the sender is unknown, which is not a finding.
- **Privacy:** alerts and logs show the sender and the reasons, never the subject or the text. An alert about an attachment names the file. The engine's own queue on this computer (`bus.data_dir`) keeps each message, without the contents of its attachments, for up to 7 days. The long-term archive leaves the subject, text and headers out.
- **Limits:** 25 MB a message, 50 parts, 5 levels, 64 KB of text. A text that is full of signs such as `<` is cut earlier, because it must fit into the event bus. What was not read is counted as `unconfirmed_lines` in `1sec status`. Encrypted mail cannot be read. Character sets other than UTF-8, UTF-16, Western European and Windows-1251 are read only as far as they are plain Latin letters. Outlook `.msg` files are not supported.
- **Start:** mail that is already in the folder is not read. Files that are copied in with an old date while the engine is off are missed.

### Read mail from a mailbox

With the source `imap`, 1-SEC signs in to a mail server every minute and reads the new messages of one mailbox. Use it when your mail is with a provider and there is no folder to follow.

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors
  sources:
    - {type: imap, log_path: "imaps://archive%40company.example@mail.company.example/INBOX"}
```

The address holds the user, the server and the mailbox. Write `%40` for the `@` in the user name. Put the password into the environment variable `IMAP_PASSWORD`. The settings of `deepfake_shield` are the same as [for a folder](#read-mail-from-a-folder).

- **Which mailbox:** one for each source, without its subfolders. All sources share the one password. The best choice is an archive mailbox that gets a copy of all incoming mail. Tell the staff if you do this, because the law may ask for it.
- **Only reading:** the mailbox is opened for reading. Messages stay unread and where they are, unless you allow 1-SEC to [move forged mail](#move-forged-mail-out-of-the-inbox).
- **Google Workspace and Gmail:** use `imap.gmail.com` and an app password.
- **Exchange Online:** use `outlook.office365.com` and no `IMAP_PASSWORD`. Register an app in Entra ID with the application permission `IMAP.AccessAsApp`, give its service principal access to this one mailbox, and set `ENTRA_TENANT`, `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET`. We could not test this with a real tenant yet.
- **Encryption:** `imaps://` checks the certificate of the server. Plain `imap://` works only for a server on the same computer.
- **Start:** mail that is already in the mailbox is not read. Messages that come while the engine is off are read later. If the server gives all its messages new numbers, for example after a restore, the messages since the last look are missed and the log says so.
- **Wrong password:** 1-SEC waits longer after each refusal, up to one hour, so that it does not lock the account.

#### Move forged mail out of the inbox

1-SEC can put a surely forged message into the folder `1-SEC suspicious` of the same mailbox. This is off by default. It needs both parts below:

```yaml
collectors:
  sources:
    - {type: imap, move: true, log_path: "imaps://anna%40company.example@mail.company.example/INBOX"}
enforcement:
  enabled: true
  dry_run: true          # set it to false when the history shows only what you would move too
  policies:
    deepfake_shield:
      enabled: true
      min_severity: HIGH
      actions:
        - {action: move_mail, min_severity: HIGH}
```

- **Which mail:** only three kinds, each with a HIGH or CRITICAL alert. A message in your own name that failed the check of your mail server although the DMARC rule of your domain asks to refuse such mail (`p=quarantine` or `p=reject`), a sender whose domain looks almost like one of yours (`own_domains`), and a program that is disguised as a document or comes from a stranger. Words alone, a new sender or a short link never move a message. Without such a DMARC rule, or when the message came through a mailing list or a forwarder that your server confirmed, you only get the alert, because honest mail can fail there too.
- **Nothing is lost:** the message stays in the mailbox, complete and unread. A server without the command `MOVE` gets a copy first, and the original goes only after the copy was checked. If a server offers neither a move nor the removal of one single message, nothing is moved and the history says why.
- **Undo:** `1sec enforce undo mail-1a2b3c4d5e`. The name stands in `1sec enforce history`. A message that came back is not moved again. If the connection breaks in the middle, the history says that it is not known whether the message moved. The same command then looks in both folders first, so that you do not get it twice.
- **Limit:** 20 messages an hour for each mailbox. After that, they stay and you only get the alerts.
- **Delay:** 1-SEC looks once a minute, so a person can open a message before it moves. It is no replacement for the filter of your mail server.
- **What we tried:** Dovecot, with and without `MOVE`, and with a connection that broke after the move. Gmail, Exchange Online and other providers were not tried with a real account. With Gmail, a folder is a label, so the message can still stand under "All mail".

### Firewall and network logs

UFW, iptables, nftables, pfSense, OPNsense, FortiGate, Cisco ASA, Suricata, Zeek, NetFlow, IPFIX and VPC flow logs of AWS: see [Read firewall and network logs](network-logs.md).

### Read output from endpoint tools you already run

1-SEC does not need any of these tools. If you already run one, the engine can follow the JSON file it writes:

| Type | File to point `log_path` at | What the engine receives |
|---|---|---|
| `falco` | Falco output with `json_output: true` and `file_output` | Each rule match, with Falco's rule name and priority |
| `tetragon` | Tetragon's JSON export file | Started processes, socket calls, and matches of your own tracing policies |
| `sysmon` | Sysmon events written as JSON lines by Winlogbeat or NXLog | Process, connection, driver, remote-thread, tampering, file, Run-key, WMI and DNS events, and some rarer ones: changed guarded registry values, unsigned libraries, direct disk reads, hidden streams, known tool pipes, blocked files, and Sysmon being stopped or changed |
| `wazuh` | `alerts.json` of a Wazuh 4.x manager. Wazuh 5 no longer writes this file and cannot be read | Each alert with its rule and level, and file-integrity changes |
| `osquery` | The osquery results log | Processes, connections, file events, cron jobs, startup items and drivers. Rows are recognized by their columns |

These events are reports by another tool. They can raise alerts, but they never trigger a local response by themselves. A rule match keeps the other tool's verdict and is not a second, independent detection. The readers do not install, configure or check the health of the tool. An osquery line with more than 1,000 rows is read up to that limit and counted as not confirmed.

A rule of another tool that matches very often raises at most 10 MEDIUM alerts a minute, and 10 more for each program with files that it has not shown in the last 10 minutes, at most 30 for all programs. What 1-SEC itself reads raises no such alert. Exactly the same match raises an alert again after 10 minutes. More serious matches have no limit per rule. Every match is kept as an event.

Tetragon starts a new file every 10 MB. When it is very busy, several files can come and go before one is read. The engine then writes a warning and counts them as `unfinished_at_boundary` in `1sec status`. Raise Tetragon's `export-file-max-size-mb`, for example to 200, and limit its policies to what you need.

### Follow files that get a new name

Some programs give each new log its own name. Winlogbeat, for example, starts `winlogbeat-20270101.ndjson`, then `winlogbeat-20270101-1.ndjson`. Use a pattern with `*`, `?` or `[...]`:

```yaml
    - type: sysmon
      log_path: 'C:\ProgramData\winlogbeat\out\winlogbeat-*.ndjson'
```

- The engine starts at the end of the newest file. It finishes each file before it opens the next one, the oldest first.
- One pattern is for one program. When two programs write matching files at the same time, lines are missed.
- Compressed files (`.gz`, `.bz2`, `.xz`, `.zst`, `.zip`) are skipped, except `.gz` files of the `json` collector.

You can also start the engine first and run a collector on the same machine. Give that process the same bus configuration and permission to read the private bus credential:

```bash
1sec collect nginx --log-path /var/log/nginx/access.log
# Or: 1sec collect auth --log-path /var/log/auth.log
# Or: 1sec collect json --log-path /var/log/cloudtrail.json
```

These collectors authenticate with the private event-bus credential. For a separate process with multiple sources, use `1sec collect all --config /path/to/collectors.yaml` and list only sources the engine is not already tailing. An explicit external `--nats-url` needs that broker's own protected credentials. [Collector instructions](https://1-sec.dev/collectors)

For custom code, adapt records to the canonical event schema and submit them through HTTP. Developers extending this repository can implement `internal/collect.Collector` for a log adapter or `internal/core.Module` for detection logic. A collector supplies telemetry; a module analyzes supported event types.

## Optional: connect an engine to the hosted dashboard

1. Save the key issued after purchase and use it to open the hosted dashboard. There is no separate login account/password to create.
2. With an owner key, create a dedicated instance credential through the hosted API. The shell variable below is a client-side example name, not an engine configuration setting:

```bash
export ONESEC_CLOUD_OWNER_KEY='your-key-from-checkout'
curl --fail-with-body -sS \
  -X POST 'https://1-sec.dev/api/v1/keys' \
  -H "Authorization: Bearer $ONESEC_CLOUD_OWNER_KEY" \
  -H 'Content-Type: application/json' \
  --data '{"action":"enroll","allowCommands":false}'
```

3. Save the returned `apiKey` and `instanceId`. Set `ONESEC_CLOUD_API_KEY` to that instance key in the engine's protected environment and configure the matching ID:

```yaml
cloud:
  enabled: true
  api_url: "https://1-sec.dev/api/v1"
  instance_id: "i-replace-with-the-returned-instanceId"
  remote_commands_enabled: false
```

4. Restart the engine with that configuration. Its cloud reporter sends heartbeats, enforcement records and correlations to the hosted dashboard. Remote commands require separate explicit permission and engine opt-in; sending telemetry alone does not enable them. A device credential cannot browse the whole dashboard; keep using your permitted human key there.

### Share a live view

To see an engine's modules, checks and newest alerts in the hosted dashboard's Live tab, add this to the `cloud` settings and restart the engine:

```yaml
cloud:
  instance_id: "i-enrolled-id-from-dashboard"
  share_live_view: true
  share_live_log: true   # optional; adds recent engine log messages
```

Both settings are off by default and need an enrolled `instance_id`. The engine sends the picture once a minute, or every five seconds while somebody has the Live tab open. The website keeps only the newest picture and stops showing it after 24 hours. It deletes the picture when you revoke the engine's credential, and when somebody opens an expired one. The Live tab pauses after 15 minutes without input.

The picture contains module names, states and event counts, optional check results, alert titles and types, and the state of the archive, delivery and response parts. Check results, alert titles and log messages can name hosts, files, addresses or accounts. Everyone who can open the account's dashboard can read them. Configured secrets are removed. Alert descriptions, event details and other log fields are not sent.

To see the same picture without sending it, run `1sec dashboard --view live`.

The hosted `/api/v1/ingest` endpoint accepts those reporting payloads. Raw application `SecurityEvent` objects belong at your engine's `/api/v1/events`; the two endpoints are not interchangeable.

## Connect responses to your own application

### Longer blocks for addresses that come back

These settings are about the action `block_ip`. They are off by default and need a restart.

```yaml
enforcement:
  repeat_blocks:
    factor: 4
    max_duration: "7d"
    remember: "30d"
  ipv6_block_prefix: 64
```

- **`repeat_blocks`:** each further block of one address lasts `factor` times as long as the one before. With a `duration` of `1h` and a factor of 4, an address is blocked for 1 hour, 4 hours, 16 hours and so on, up to `max_duration`. More alerts during a block do not count as a new block. After `remember` without a block, the count starts again. If you end a block with `1sec enforce undo`, its count is deleted too. This also works after a restart. The count of at most 5,000 addresses is kept on disk and survives a restart. No block lasts longer than 3650 days: a longer `duration` is shortened, with a warning at the start.
- **`ipv6_block_prefix: 64`:** blocks the network of an IPv6 address. A provider gives each customer a whole network, so one computer can change its address at will. Only the single address is blocked if the network holds an address of this computer, its router or an entry of an allow list, and for private addresses.
- Durations can use days, such as `7d`.

### Block a whole IPv4 range

Some attacks come from many addresses of one network. A person can block the range:

```bash
1sec enforce block 203.0.113.0/24 --for 2h
1sec enforce undo 203.0.113.0/24
```

- `block` also takes one address. Without `--for`, a block lasts one hour. A block of a range lasts at most 30 days and ends by itself, also after a restart of the engine.
- The widest range is a `/16` (65,536 addresses). Write the first address of the range: `203.0.113.0/24`, not `203.0.113.5/24`.
- 1-SEC refuses a range that holds an address of this computer, its router, its own private network, an entry of an allow list (`global_allow_list` or `allow_list`), an entry of `management_access.allowed_sources` or a `trusted_proxies` entry. It also refuses loopback, link-local, multicast and broadcast addresses. On macOS the router is not known. There, every range inside a network of this computer is refused.
- The command refuses a range that holds the address from which you work over SSH. It cannot see this in every case, for example inside an old `tmux` session. **Put the address from which you manage the computer into `global_allow_list` before you block ranges.**
- With `enforcement.dry_run: true`, the command only says what it would do.
- `undo` with a range ends the block of exactly this range. `undo` with one address ends every block that holds it, so a range ends as a whole.

1-SEC can also widen a block by itself. This is off by default and needs a restart:

```yaml
enforcement:
  ipv4_block_range:
    prefix: 24
    min_addresses: 5
```

When a policy blocks an address and `min_addresses` addresses of its range are then blocked at the same time, 1-SEC blocks the range for the `duration` of that policy. Every one of these addresses had its own alert. `prefix` is from 24 to 30, and `min_addresses` at least 3. All checks above apply, and a private address never widens a block. If a range may not be blocked, only the single address is blocked. After you end the block of a range, 1-SEC does not block it by itself again for 24 hours.

A range also cuts off people who did nothing. Use this on a server with few visitors, or with a small range. A source address in a log line can be forged, so an attacker who can write many false addresses can make 1-SEC block a range. Keep partners and payment services in `global_allow_list`. In `dry_run` nothing is blocked, so you will not see a range in the records.

All firewalls that 1-SEC uses take ranges: `iptables` on Linux, `pf` on macOS and Windows Firewall. Ranges are in `GET /api/v1/blocks.txt` as `203.0.113.0/24`, and the web door refuses them with `refuse_addresses: ["blocked"]`.

To close the whole network of a computer for a while, see [Cut a computer off the network](isolate.md).

### Share the blocked addresses with another firewall

Set `enforcement.block_list.enabled: true`. Then `GET /api/v1/blocks.txt` gives the blocked addresses, one per line. pfSense and OPNsense can load it as a URL table, and most other firewalls have a similar feature.

- Give the firewall its own read-only key (`server.read_only_keys`). It can send the key in the `X-API-Key` header, or as the password of an ordinary web sign-in with any user name. The sign-in form works only for this list. Use HTTPS when the firewall is another computer.
- The list has only blocks that are active on this computer. In `dry_run` nothing is blocked, so the list is empty. Addresses in `global_allow_list` are never in it.
- If the blocks are not known, for example during the start, the answer is an error and not an empty list. Firewalls usually keep their last list then.
- Load the list every few minutes. A block ends on the other firewall only when it loads the list again.

### Runtime process containment

For process/start/execution and fileless telemetry, supply the observed actor's `process_id` or `pid`, together with its reporting host (`process_host`, `hostname`, `syslog_hostname` or `host_id`). Supplied PID aliases must agree; supplied host identities must match the local executor's hostname or interface addresses. A client `source_ip` does not identify the process's host. PIDs may be integer strings or exact integral JSON numbers. Name-only, missing, fractional, conflicting, remote and container-namespace evidence remains alertable but does not authorize local termination.

For injection telemetry, `source_pid` identifies the actor; `target_pid` identifies the victim and is never used as a kill target. Run the executor in the same host/PID namespace as its trusted collector. Host labels are telemetry assertions, not authentication; protect collector and API credentials.

Network syslog is observational: its sender-supplied hostname, program and PID never authorize a local runtime kill, including when the header names this host or loopback. Use an authenticated, authorized endpoint producer for process containment. Unknown/ambiguous SSH log formats remain visible without guessing an actionable peer from a username substring. See the [November readiness and evidence update](security-updates/2026-11-05-enterprise-readiness.md).

Dry-run, severity, approvals, allowlists and response policy still control whether an eligible action runs. Review skipped-action records when an alert lacks executable evidence. Runtime file-integrity events retain `affected_path` for investigation; changed configuration or victim files are not automatically quarantined. See the [source-update contract and tests](security-updates/2026-10-30-runtime-containment.md). These source fixes are not in downloadable v0.4.29 binaries.

Read alerts or configure supported webhooks/response policies to connect detection to your own workflow. For an existing management gateway, `POST /api/v1/access/check` can supply an explicit decision after the operator configures its policy. The gateway must enforce that decision before forwarding and deny on errors/timeouts; see the [access-check contract](security-updates/2026-10-14.md#gateway-integration).

Customers can implement these adapters in their own code. Sending telemetry does not automatically place 1-SEC inside their request or tool-execution path, and the event-ingestion acknowledgment is not authorization to proceed. These integration choices do not require adding a login system to 1-SEC.

## Keep webhook deliveries and alert reviews

Alerts sent to `alerts.webhook_urls` are retried with increasing delays. By default the queue is in memory and is lost when the engine stops. Two optional folders keep records on disk:

```yaml
alerts:
  webhook_urls: ["https://hooks.example.com/1sec"]
  delivery_dir: ./data/deliveries   # pending and failed deliveries, and receipts
  review_dir: ./data/reviews        # who reviewed an alert, when, and why
```

- **Message:** Slack (`hooks.slack.com/services/`), Discord (`discord.com/api/webhooks/`) and Teams (addresses from the Workflows app, and `*.webhook.office.com`) get a readable message. Every other receiver gets the alert as JSON. In a chat, the first alert of a module and each more serious one arrive at once. The others follow as one summary every 30 seconds, because these services accept about one message per second. `enforcement.alert_batching` replaces this grouping; with `enabled: false`, each alert is one message.
- **Tickets in Jira Cloud:** make an automation rule with the trigger "Incoming webhook" and the action "Create issue". Add `<webhook URL>/<secret>` to `webhook_urls`. In the rule, `{{webhookData.title}}`, `{{webhookData.severity}}`, `{{webhookData.description}}` and `{{webhookData.id}}` are the fields of the alert. Add a condition on the severity, or every alert becomes a ticket. This follows the documentation of Atlassian and is not tested with a real Jira.
- **PagerDuty, ServiceNow and Jira:** use [`alerts.outputs`](#incidents-in-pagerduty-and-tickets-in-servicenow-or-jira).
- **Address:** a receiver needs a public address. The engine refuses private, loopback and redirected destinations and puts the alert with the reason in the failed deliveries. For a log server inside your network, use [`alerts.outputs`](#send-alerts-to-a-log-system-siem) or read alerts from the API.
- **Deliveries:** a stored delivery is retried until the receiver answers with a 2xx status. A restart can repeat it but does not lose it. If the receiver refuses it with a 4xx status other than 429, it moves to the `dead` folder. Nothing is deleted from that folder, so remove old files yourself. An alert waits a moment to be stored; a crash or power loss in that moment loses it. Drop repeats by the `X-1SEC-Delivery-ID` header. The folder holds alert content and webhook addresses; the engine limits it to its own user. A delivery that gets no answer for 7 days, or whose address you remove from the settings, also moves to `dead`. At most 10,000 pending and 10,000 refused deliveries are stored.
- **Summaries:** to get one message per module and source address in place of one per alert, set `enforcement.alert_batching.enabled: true`. A summary has the number of alerts, the highest severity and up to five alert IDs. Alerts wait up to `window_duration` (30 seconds by default) in memory, also critical ones. A normal stop sends what is waiting; a crash loses those messages but not the stored alerts.
- **Receipts:** `GET /api/v1/enforce/webhooks/stats` lists the last 200 receipts with the host, status, attempts and times. A receipt proves that the endpoint answered. It does not prove that a person saw the alert.
- **Reviews:** `1sec alerts false-positive <id> --note "nightly backup"` saves the decision before the alert changes. If the review cannot be saved, the alert is not changed. A damaged review file does not stop the engine; new reviews are refused until you repair it. A named operator is recorded by ID. With a shared key, the record says that the person is unknown. List reviews with `1sec alerts reviews`.
- **After a restart:** the newest alerts of the last 30 days are back in `1sec alerts` and the dashboards, with their status. Deleted and cleared alerts stay away. Restored alerts are only shown: no webhook or response runs again. This needs the built-in event store. With an external broker the list starts empty. For older alerts, use `archive.enabled: true`.

## Get a description of the API for your tools

`GET /api/v1/openapi.json` returns an OpenAPI 3.1 description of this engine's own API. Many tools can make a client or a request collection from it. It names every call with its parameters and body, and the permission that a named operator needs. It does not describe the fields of the answers. A read-only key is enough to fetch it.

```bash
curl -sS -H "X-API-Key: $ONESEC_API_KEY" http://127.0.0.1:1780/api/v1/openapi.json -o 1sec-api.json
```

## Search past events and alerts

```bash
1sec events search --since 24h --user alice
1sec events search --ip 192.0.2.0/24 --type login_failure --limit 200
1sec events search --text "invoice.exe" --since 2027-01-10 --until 2027-01-12 --format csv --output hits.csv
1sec alerts --since 7d --ip 192.0.2.7 --text "sign-in"
```

- **Filters:** `--since`, `--until`, `--ip` (an address or a network), `--user`, `--type`, `--module`, `--severity` (at least) and `--text`. All of them must fit. `--text` finds part of a word in any value, without regard to capitals; the others must be exact. Some events have two names, such as `login_failure` and `auth_failure`, and a search for one finds both. An unknown filter is an error.
- **Time** is when 1-SEC stored the record. The time in the log line can be different, for example after an outage.
- **How much was read:** the answer ends with the number of records, the first and last time and if older ones were not read. Then repeat the command with `--before` and the value it names.
- **API:** `GET /api/v1/events` and `GET /api/v1/alerts` take `since`, `until`, `ip`, `user`, `module`, `type`, `min_severity`, `text`, `limit` (at most 1000) and `before`. The field `searched` has `records`, `complete` and `next`. One request reads for at most 8 seconds (about 200 to 600 MB on a desktop computer), then `next` goes on. Only one event search runs at a time; the next one gets HTTP 429.
- **Who may search events:** a full key, or an operator who may change alerts (analyst and above). Events say more about people than alerts do, so a read-only key is refused, and each event search is in the audit trail. Without any key set, the engine's own user can search on the same computer.
- **Secrets:** passwords, tokens, cookies and raw data are replaced before the text filter reads them. This is best effort: a secret in an unusual place can remain.
- **Alerts:** the search reads the alert list, so at most the newest `alerts.max_store` alerts. Alerts from before this version have no user field; find them with `--text`.

### How long records stay

Without a change, events stay 7 days or 1 GB and alerts 30 days or 512 MB, whatever comes first. Set other limits in the settings file and restart:

```yaml
bus:
  keep:
    events_days: 90
    events_mb: 20480
    alerts_days: 365
    alerts_mb: 2048
```

The disk needs room for the numbers that you set. A smaller number deletes older records at the next start. The optional archive (`archive.enabled`) keeps everything until you set `archive.keep_days` or `archive.keep_mb`. Then it deletes its oldest files, checks each hour, and never touches the file in use. `1sec archive status` shows its size. The search does not read the archive: use `1sec archive restore`.

## Keep a known false alarm quiet

When you checked an alert and it is harmless, an exception keeps the next ones like it quiet:

```bash
1sec alerts ignore 1f6c0a52 --for 30d --reason "nightly backup from the office"
1sec alerts exceptions                  # list them, --all also shows the ended ones
1sec alerts exceptions remove ex-0123456789
```

- **What happens to these alerts:** they are still saved, marked with the exception and counted, and attack chains still see them. Nobody gets a message (webhook, email, log system, hosted dashboard, parent engine) and no response starts. `1sec alerts` hides them and says how many; `--ignored` shows them. JSON, CSV and SARIF output always has them.
- **What must fit:** the module, the type, the title and the address of the alert that you name. An alert without an address needs the same user, file, computer and resource instead, so an exception for one package, bucket or namespace never covers another. Choose yourself with `--match address,user`, or take a small network with `--range 192.0.2.0/28` (at most a /24, for IPv6 a /64). There is no exception for everything.
- **Can an attacker use it?** The command says for each condition if an outsider can choose it. Anybody can type a user name or choose a file name, so an exception for a name never covers an alert that has an address. If an outsider can choose every condition, the command changes nothing until you add `--accept-risk`. An address is safe only if the log has the real one: when your program takes it from a header such as `X-Forwarded-For`, an outsider may choose it too. Everybody behind a proxy or router shares its address.
- **Critical alerts** stay loud unless you add `--critical`. With [named operators](#choose-the-right-credential), only an administrator can do that; the other exceptions need the right to change alerts.
- **No exception** is possible for alerts that add up what many addresses did, such as "Password Spraying From Many Addresses". They name only the last address, so an exception would hide the others.
- **End:** 30 days by default, at most 365. `1sec status` shows how many are active, when the next one ends and how many ended in the last week. At most 200 are active at a time.
- **Record:** reason, author and end are saved in `alert-exceptions.json` in `bus.data_dir`, with the last 200 ended ones. A named operator is recorded by ID. With a shared key the name is only what the caller wrote. Changes are in the audit trail too. If the file is damaged, no exception is used, every alert goes out and the status says so.

## Follow an attack chain as one incident

Some attacks show up as alerts of several modules, for example guessed passwords and then connections to other computers. 1-SEC reports such an attack chain and opens an incident for it. Later alerts about the same person, computer or address join the incident.

```bash
1sec incidents                                   # --state open shows only open ones
1sec incidents show inc-0123456789ab             # alerts in order, and what is still open
1sec incidents show inc-0123456789ab --format html --output report.html   # or markdown, json
1sec incidents explain inc-0123456789ab          # ask your own AI model; off by default
1sec incidents assign inc-0123456789ab --to anna  # who works on it; --to "" for nobody
1sec incidents close inc-0123456789ab --note "our own test"
1sec incidents reopen inc-0123456789ab
```

An incident only keeps things together. It changes no alert, sends no message and starts no response.

- **What opens one:** only a known attack chain, never a single alert. If an [exception](#keep-a-known-false-alarm-quiet) keeps so many alerts quiet that the rest is no chain, no incident opens. The same is true for a chain that only the address of a proxy links. If the alerts behind the proxy also name the same person or computer, and make the chain without the others, the incident takes only these. `1sec incidents` says how many chains opened none.
- **How long alerts join:** until 24 hours have passed without a new one, and at most 30 days after the start.
- **By the person:** the same ID from the log, the same mail address, or the same login name on the same computer. A name alone is not enough: two systems can each have a `kim`.
- **By the computer:** the same name, for alerts of Medium or higher.
- **By the address:** only a public one. One IPv6 network of the size /64 counts as one address, because one customer usually has all of it. Private addresses, addresses of a provider network (100.64.0.0/10), and the proxies in `web_door.trusted_proxies` and in the `trusted_proxies` of a log source never bring an alert in. If the address fits but the alert names another person, it does not join, and the incident counts it.
- **Several names in one chain:** if its alerts name different people, a name that only one alert has is shown but brings nothing in. It can be a victim, or a stranger behind the same address. Computers and addresses work the same way.
- **Closing:** a closed incident takes no more alerts and counts those that fit. A new attack chain about the same subject within the join time opens it again. The state is then `reopened`.
- **Right to close or assign:** the same as for changing alerts. A named operator is recorded by ID.
- **What is stored:** `incidents.json` in `bus.data_dir` has the time, severity, module, title, person, computer and address of each alert. It survives a restart and stays when the alert list forgets the alert. Your changes are saved at once, a new incident within about a second, and other alerts within a minute, so a crash can lose the last minute. Without `bus.data_dir`, incidents end with the engine.
- **Limits:** 200 incidents, 200 rows and 20 subjects in each. Equal alerts share one row with a number. When the rows are full, a more serious alert takes the row of a less serious one. Closed incidents go first, then open ones, each time the oldest of the tenant and kind of subject (computer, person or address) with the most incidents. So many attacks from new addresses do not push out the incident of a person. What found no room is counted.

The names come from your logs, and nobody verified them. Alerts in one incident do not prove one attacker, and an attack that fits no known chain opens no incident. A report names these open questions.

You can change two things, or switch incidents off. Restart the engine afterwards:

```yaml
incidents:
  join_for: 24h                       # 1h to 7d
  shared_addresses: ["203.0.113.0/28"]  # public addresses that many people use, such as your office or VPN
  off: false
```

**API:** `GET /api/v1/incidents?state=open&limit=50`, `GET /api/v1/incidents/{id}`, `POST /api/v1/incidents/{id}/close` and `/reopen` with `{"note": "..."}`, and `/assign` with `{"owner": "anna"}`. The owner is a name to read. It gives no rights, and 1-SEC tells nobody. An AI assistant can read incidents with [`1sec mcp`](ai-agents.md#let-an-assistant-read-1-sec).

## Send alerts to a log system (SIEM)

`alerts.outputs` sends each alert to a log server that you name, also one inside your network. It is off until you add an entry. You can set it only in the settings file, not over the API or from the hosted dashboard. Changes need a restart.

```yaml
alerts:
  delivery_dir: ./data/deliveries     # keep waiting alerts across outages and restarts
  outputs:
    - name: siem                      # required: small letters, digits, - or _
      type: syslog
      address: 10.0.0.5:6514
      protocol: tls                   # udp, tcp or tls
      format: cef                     # cef, leef or json (default)
      framing: octet                  # tcp and tls: octet (default) or newline
      ca_file: /etc/1sec/siem-ca.pem  # optional: trust only this CA
    - name: splunk
      type: splunk_hec
      url: https://splunk.internal:8088   # /services/collector/event is added
      token_env: SPLUNK_HEC_TOKEN         # the name of the variable, not the token
      index: security                     # optional
    - name: search
      type: elasticsearch                 # also OpenSearch
      url: https://es.internal:9200
      index: 1sec-alerts                  # default
      token_env: ELASTIC_API_KEY
      auth: apikey                        # apikey (default), basic (user:password) or bearer
```

- **Syslog:** RFC 5424, facility local0. Severity: critical 2, high 3, medium 4, low 5, info 6. CEF and LEEF use 10, 8, 5, 3 and 1. Each alert is one record. Line breaks in alert text cannot start a second record. A title is cut at 512 bytes and a description at 4,096. The thing that an alert is about, such as a bucket or a package, is in `cs2` (label `resource`) in CEF, in `resource` in LEEF and in `subject.resource` in JSON.
- **What "sent" means:** Splunk and Elasticsearch confirm each alert. Syslog has no confirmation, so a record written while a connection breaks can be lost. UDP is best effort: a lost packet is not noticed, long records can be cut by the receiver, and nothing is kept across restarts.
- **Certificates:** they are always checked. With `ca_file`, only that CA is trusted. Plain `http://` works only for this computer. No proxy is used.
- **Tokens:** read from the environment when the engine starts. The engine does not start when the variable is empty. Tokens are not logged or stored.
- **Outages:** an alert is retried. With `delivery_dir` it waits on disk for up to 7 days, also across restarts. Without it, it waits in memory for up to 1 hour. A rejected token (401 or 403) is retried too. Other 4xx answers move the alert to the failed deliveries. Elasticsearch uses the alert ID, so a repeat does not make a second record.
- **Limits:** at most 8 outputs, 1,000 alerts in each queue and 10,000 stored alerts for each. When a queue is full, further alerts are dropped and counted. A slow receiver does not slow down detection.
- **Status:** `1sec enforce webhooks stats` and `GET /api/v1/enforce/webhooks/stats` show sent, waiting, failed and dropped alerts for each output. `1sec enforce webhooks dead-letters` lists failed ones.

The webhook rule does not change: `webhook_urls` still refuses private addresses.

### Alerts by email

An output of type `email` sends alerts through your mail server:

```yaml
alerts:
  delivery_dir: ./data/deliveries
  outputs:
    - name: mail
      type: email
      address: smtp.example.com:587    # server:port
      protocol: starttls               # starttls (default), tls (port 465) or plain (this computer only)
      from: 1-SEC <alerts@example.com>
      to: [ops@example.com, night@example.com]   # at most 20
      username: alerts@example.com     # optional
      password_env: SMTP_PASSWORD      # the name of the variable, not the password
      min_severity: high               # default
      group_minutes: 5                 # default
      max_per_hour: 20                 # messages, default
      report: weekly                   # optional: also a report, daily or weekly
      report_hour: 8                   # default, by the clock of this computer
      # ca_file: /etc/1sec/mail-ca.pem
```

- **When mail is sent:** the first alert at once. Alerts of the next `group_minutes` follow together in one message. An alert that is more serious than the last one sent does not wait.
- **Limit:** after `max_per_hour` messages, alerts are collected until the limit allows the next one. A message lists 25 alerts and counts the rest.
- **What a message holds:** title, severity, module, time, computer, alert ID, a short description and next steps, in plain text. Commands are cut from the description and values that look like secrets are hidden. This is best effort, so treat the mailbox as private. Raw records are not sent.
- **Report:** `report` adds one message a day, or one each Monday. It counts the alerts of that time by severity and kind, says how many serious ones are still open, and names log sources that went quiet. It also comes when nothing happened, so a missing report tells you to look. A report that was due while the computer was off is sent after the start.
- **Connection:** TLS is required and certificates are always checked. A server without STARTTLS gets nothing. No proxy is used. Sign-in is `PLAIN` or `LOGIN`; OAuth and client certificates are not supported.
- **Failures:** a message is retried as described above. A wrong password is tried again too, so check `last_error`, because some providers lock an account after many failures. A permanent refusal (5xx) moves the message to the failed deliveries. An address that the server refuses is left out when others are accepted.
- **Restarts:** with `delivery_dir`, messages wait on disk. Alerts that are still being collected are saved when the engine stops normally, but are lost if it is killed.
- **Status:** `sent` counts messages. `collecting`, `held_by_hourly_limit` and `not_listed` show what the grouping and the limit did.

### Incidents in PagerDuty and tickets in ServiceNow or Jira

```yaml
alerts:
  delivery_dir: ./data/deliveries
  outputs:
    - name: oncall
      type: pagerduty
      token_env: PAGERDUTY_ROUTING_KEY   # the integration key of an "Events API v2" integration
      # url: https://events.eu.pagerduty.com   # only for the EU service region
      min_severity: high                 # default
      max_per_hour: 30                   # for each severity, default
    - name: desk
      type: servicenow
      url: https://example.service-now.com   # /api/now/table/incident is added
      token_env: SERVICENOW_LOGIN        # user:password
      auth: basic                        # basic (default) or bearer, with an OAuth token
    - name: tickets
      type: jira
      url: https://company.atlassian.net # or the address of your own Jira Data Center
      project: SEC                       # the key of the project
      issue_type: Task                   # default
      token_env: JIRA_LOGIN              # for Jira Cloud: mail address:API token
      # auth: bearer                     # for a personal access token of Jira Data Center
```

- **PagerDuty:** an alert opens an incident. When somebody acknowledges, resolves or reopens the alert in 1-SEC, or marks it as false, PagerDuty follows. A change in PagerDuty does not come back to 1-SEC.
- **ServiceNow:** an alert makes one record with title, text, impact and urgency. Its `correlation_id` is `1sec-` and the alert ID. 1-SEC looks for that ID first, so a repeated delivery makes no second record. Use an account with the right to read and create records of this table only. Without the right to read, a lost answer can make a second record. 1-SEC does not close records. For another table, give its full address, such as `https://example.service-now.com/api/now/table/sn_si_incident`.
- **Jira:** an alert makes one issue with title, text and three labels: `1-SEC`, the severity such as `1sec-high`, and `1sec-` with the alert ID. 1-SEC looks for the last label first, so a repeated delivery makes no second issue. Jira can take some seconds until its search knows a new issue, so a second one is possible after a lost answer. The account needs the rights to browse the project and to create issues, and the field "Labels" must be on the form for new issues. When Jira refuses an issue, `last_error` holds its reason. 1-SEC sets no priority and closes nothing. The text stands in a block that Jira shows as it is, so that nothing in it becomes a link or calls a person.
- **Limit:** each severity has its own `max_per_hour`, so a flood of High alerts does not hold back a Critical one. When the limit is reached, one message says so. Further alerts are only in 1-SEC, and `held_by_hourly_limit` counts them.
- **What leaves your network:** title, severity, module, type, time, computer, address, account, alert ID, a short description and next steps. Commands are cut and values that look like secrets are hidden, as for email. Raw records are not sent.
- All three follow the documentation of the makers and were tested against stand-ins, not with a real account.

## Check readiness separately from liveness

`GET /live` confirms that the HTTP process responds. `GET /health` is readiness and returns 503 when the broker is absent/disconnected, configured modules have not started, a module has held one event for too long, enabled archival is failing, or an enabled Rust process is absent. Both are unauthenticated probes. Helm liveness/startup use `/live` and readiness uses `/health`, so a temporary storage outage can remove readiness without creating a restart loop. These probes do not yet prove collector delivery, consumer progress or complete sensor coverage.

Archival requires an explicitly writable, persistent `archive.dir`; hardened container defaults persist `/data/nats`, not `/data/archive`. Failed archive writes retry through retained broker deliveries. Committed gzip records use standard concatenated members; duplicate delivery remains possible. Review `write_failures`, `last_error` and broker retention limits, and test restoration before choosing an operating load or retention promise.

## Numbers for Prometheus

`GET /api/v1/metrics/prometheus` gives numbers about the engine in the text format of Prometheus. It always needs a key, also on the same computer. A key from `server.read_only_keys` is enough; with named operators, one that may read.

```yaml
scrape_configs:
  - job_name: 1sec
    metrics_path: /api/v1/metrics/prometheus
    authorization:
      credentials_file: /etc/prometheus/1sec.key
    static_configs:
      - targets: ["127.0.0.1:1780"]
```

- **What is there:** version, running time, events and alerts stored or lost, each module (running, stuck, events, failures), open alerts by severity, and whether blocking works. About 80 series, and the number does not grow.
- **What is not there:** addresses, users, paths, event types and alert titles. Use `1sec alerts` or [Send alerts to a log system](#send-alerts-to-a-log-system-siem) for those.
- **Alarm ideas:** `up{job="1sec"} == 0`, `onesec_module_stuck == 1`, `rate(onesec_bus_events_failed_total[5m]) > 0`. Numbers that end in `_total` start at 0 again after a restart.
