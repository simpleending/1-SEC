# Optional module checks

These checks extend the 16 built-in modules. Each is off until you add its setting, except the [process checks on Linux](#watch-new-processes-without-an-agent). All of them run inside the engine and need no extra program. If you configure a file that is missing, damaged or too large, the engine does not start, so a check is never silently absent. Three inputs that change while the engine runs are treated differently: a bad advisory, a bad account state file or an unreadable dataset history raises an alert, and the rest of the protection starts. Run `1sec config --validate` after you change a setting: it reads the files as the engine will, except the decoy folders, the dataset history and the process sensor.

`GET /api/v1/modules` shows the state of each check under `evidence`: what is loaded, how old it is, and what is still unknown. Unknown is not a pass.

API request checks and ransomware canaries are described in the [README](../README.md#opt-in-request-checks-and-canaries).

## Use your own detection rules

1-SEC reads rules in the open [Sigma](https://sigmahq.io/) format, which many products and public collections use.

```yaml
rules:
  paths: ["/etc/1sec/rules"]   # files or folders with .yml files
  disable: ["11111111-2222-3333-4444-555555555555"]   # rule IDs to leave out
```

Test a folder first, without an engine:

```bash
1sec rules check /etc/1sec/rules
1sec rules check /etc/1sec/rules --events saved-events.jsonl
```

Restart the engine after a change. `GET /api/v1/status` shows under `custom_rules` how many rules are loaded, refused and matched, and how many wait for a kind of event that has not arrived.

- **What works:** selections, wildcards, `1 of` and `all of`, `not`, and the modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `lt`, `lte`, `gt`, `gte`, `neq`, `exists`, `cased`, `windash`, `wide`, `base64`, `base64offset` and `fieldref`. Correlation rules of the types `event_count` and `value_count` count events for up to one day.
- **What is refused:** `temporal` correlations, `timeframe`, counting with `|`, filter files, placeholders, and expressions with look-ahead. The engine lists each refused rule with the reason and uses the others.
- **Which events:** started programs, network connections, DNS queries, files, drivers and Run keys from the built-in monitor or your own tools; web requests; sign-in logs; and the original fields of AWS CloudTrail, Kubernetes audit, Azure, Google Cloud and Windows records that arrive through the `json` collector. A rule can use only the fields that the source reports. For any other 1-SEC event, use `product: 1sec` with the event type as `service`, and 1-SEC's own field names.
- **Alerts:** the level of the rule sets the severity. A rule can never start a block. Each rule raises at most 30 alerts a minute; the rest are counted.
- The public SigmaHQ collection of July 2026 (3,302 rules) loads completely. Each automated check of 1-SEC repeats this. A public collection contains rules that are noisy on some computers. Start with a few, and leave out what does not fit.

## Look for known malicious files

```yaml
modules:
  runtime_watcher:
    settings:
      known_bad_files:
        lists: ["/etc/1sec/known-bad.txt"]
        max_file_mb: 64                       # larger files are not read
        yara_program: "/usr/bin/yara"         # optional
        yara_rules: ["/etc/1sec/own.yar"]     # needs yara_program
```

The engine compares each started program, each changed file in the watched folders, and each hash that your other tools report. A list has one SHA-256, SHA-1 or MD5 hash on each line and an optional name. The ClamAV forms `hash:size:name` work too. Up to 5 million hashes are read. The engine downloads nothing, so keep the lists up to date yourself and restart the engine after a change.

- A listed file raises a critical alert. A YARA match raises a high alert, because rules can be wrong.
- The program has already started when the engine reads its file. This check reports; it does not stop the start.
- A harmless file is read again only when its size or time changes. `GET /api/v1/modules` shows how many files were checked, found, skipped and failed.
- A hash finds only exact copies. One changed byte makes another hash.

## Match local threat feeds

The network module compares source addresses, destination addresses and DNS names with files on disk. It downloads nothing.

```yaml
modules:
  network_guardian:
    enabled: true
    settings:
      threat_feed:
        files: ["/etc/1sec/feeds/blocklist.txt", "/etc/1sec/feeds/indicators.json"]
        stale_after_hours: 72   # 1 to 8760
        check_seconds: 60       # 1 to 86400
```

A file is either a plain list (one IP address or CIDR per line) or a STIX 2.1 bundle. From STIX, the engine uses indicators with one exact address or domain comparison, and counts the rest as unsupported.

- An expired indicator raises no alert. A match in a file older than the limit is marked stale.
- If a changed file is damaged, the engine keeps the last good copy and raises an alert.
- Only a current match on a public source address can start a configured response.
- File age is the modification time, so copying an old feed makes it look new. Replace feeds by rename, not by writing in place.

## Declare the network segments you expect to see

```yaml
modules:
  network_guardian:
    settings:
      segment_coverage:
        stale_after_minutes: 60
        segments:
          - {name: office, cidr: 10.1.0.0/16}
          - {name: cameras, cidr: 10.2.0.0/16}
```

Each segment is reported as seen, not seen or stale. This covers only the segments you list. It does not discover networks.

## Check devices against an inventory and vendor advisories

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      device_inventory: /etc/1sec/devices.json
      device_inventory_stale_days: 90
      csaf_advisories: /etc/1sec/advisories   # one CSAF 2.0 file, or a folder of them
```

```json
{"devices":[{"id":"plc-1","ip":"10.0.0.1","mac":"00:11:22:33:44:01","vendor":"Acme","model":"PLC 9",
 "firmware_version":"1.0","firmware_date":"2025-06-30","observed_at":"2026-12-01T08:00:00Z","source":"asset register"}]}
```

The module alerts when a device event comes from an address that is not listed, or when the reported firmware differs from the listed version. An advisory applies only when vendor, product and version match exactly. Version ranges and combined products stay unknown, so check those devices yourself. Both inputs are read at start. A file in the advisory folder that cannot be used is skipped and reported. An exact copy of an advisory counts once. If the folder holds two revisions of one advisory, both count and the problem is reported: a device that either one lists as affected stays affected until you remove the old file.

To compare firmware hashes that your devices report, add lists of approved and unwanted files. Quote every value:

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      known_firmware:
        "Acme:PLC 9":
          - "0000000000000000000000000000000000000000000000000000000000000000"   # your own value
      vulnerable_firmware:
        "1111111111111111111111111111111111111111111111111111111111111111": "withdrawn by the vendor"
```

These lists use `device_id`, `vendor`, `model` and `firmware_hash` from `firmware_check` events. A vendor and model without a list is not judged. The hash comes from the reporter; the engine does not read the device.

## Import a cryptography inventory

```yaml
modules:
  quantum_crypto:
    enabled: true
    settings:
      cbom:
        file: /etc/1sec/cbom.json        # CycloneDX JSON, 1.6 or later 1.x
        certificate_expiring_days: 30
        stale_after_days: 90
```

The module counts algorithms that a quantum computer could break, and certificates that are expired or close to it. It alerts again when another certificate comes close to its end date. The engine does not scan systems to create this file.

## Watch new processes without an agent

On Linux this is on by default, together with the two checks below it. Set `process_monitor: false` to turn all of it off. On Windows and macOS, `1sec up` without a settings file turns it on. With your own settings file it is off until you set it there.

```yaml
modules:
  runtime_watcher:
    enabled: true
    settings:
      process_monitor: true
      process_poll_seconds: 2              # 1 to 60
      process_max_events_per_minute: 600   # 1 to 6000
```

The engine reads the operating system's process list on Linux, Windows and macOS, and sends each new process through the runtime checks.

- A process that starts and ends between two reads is missed, unless you turn on the [Linux process notifications](#optional-linux-process-notifications-in-the-072-candidate) below.
- Without enough permission, some processes have no path or command line. The state then shows `degraded`.
- Command lines are not published to the event bus. When one contains a known command that deletes backups or wipes disks, only that command is passed to the ransomware module. Alerts hide values that look like secrets. That is best effort: an unlabeled short secret can remain.
- Above the limit per minute, new processes are counted but not checked. An alert says so, at most once an hour.
- These alerts never stop a process, because the operating system may have reused its ID.

**With the packaged systemd service:** `packaging/systemd/1sec.service` runs the engine as its own user without special rights. It then reads the process list, but not the program path of other users, and the state shows `degraded`. The process notifications, the check of opened files and the kernel checks below need root or the rights named there, so they are `unavailable` with that service.

### Optional Linux process notifications in the 0.7.2 candidate

With the process check on, the engine also asks Linux to announce each program start (the process connector). Set `kernel_process_events: false` in the same settings block to turn this off. It needs root, or the network administration right (`CAP_NET_ADMIN`). The host must support the connector and accept a subscription from the current namespace and account. No additional service or driver is bundled.

The Runtime Watcher evidence under `process_monitor.kernel_events` shows the subscription state, fork, exec and exit counts, stream loss indicators, extra polls and the number of programs inspected. The engine reads each program as soon as Linux announces it, so it also sees short commands and a process that replaces its own program. If the program has already ended, the engine asks for an earlier table read, up to twice a second. A program that ends within a fraction of a millisecond can still be missed. With notifications on, `process_max_events_per_minute` defaults to 6,000. Thread events and repeated execs mean the counters cannot be compared one for one with process starts.

A missing acknowledgement after three seconds, a temporarily unavailable connector or a closed stream leaves ordinary polling in place while the engine reconnects. Retries wait one second at first and at most one minute. A rejected subscription, a missing permission or an unsupported system is not retried. After a gap the state stays `degraded`, even when notifications resume. Look for `unavailable` or `degraded` in the kernel evidence. A loss indicator describes a gap of unknown size. Zero reported losses cannot prove completeness.

### Who opens password, key and log files

On Linux, the engine is told when a program opens one of these files. Set `sensitive_file_watch: false` in the same settings block to turn this off.

| Files | Alert |
|---|---|
| `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d`, `/etc/pam.d`, `/etc/pam.conf`, `/etc/security/pwquality.conf` | A program that has no reason to read or change them. Medium; High for a server program that was already running; Low for backup and management tools |
| Private keys in `/root/.ssh` and `/home/*/.ssh` | A program other than SSH and similar tools reads one |
| `authorized_keys` in the same folders | The file was changed. Low |
| `/etc/ld.so.preload` | The file appeared. High |
| Files in `/var/log` and the folders directly below it | A log that held entries was emptied by something other than log rotation |

- It needs root. Without it the state shows `unavailable`, and everything else keeps working.
- The engine only observes. It never holds up or refuses an open.
- To name a very short program, it needs the process notifications above. WSL and most containers do not offer them. A program that ended before it could be named is counted in `unnamed_programs` and raises no alert.
- A program that only calls itself `sudo` is not trusted. It must also be installed in a system folder.
- In containers, the password, `sudo` and sign-in files and the keys of `root` are watched too. A new container is covered after a few seconds.

### What running programs ask the kernel

On Linux 5.8 or newer with an x86-64 or arm64 processor, the engine also asks the kernel to report a few calls. Set `kernel_call_watch: false` in the same settings block to turn this off. It needs the file watch above.

| What a program does | Alert |
|---|---|
| Makes a link, or a second name, for a password file | High |
| Makes a link to `/`, `/etc` or `/root` | Medium |
| Opens a file in `/etc` or an SSH key through a path such as `../../../etc/passwd` | Medium for password and SSH files; High when a web or database server does it; otherwise Low. Not reported for commands typed in a shell |
| Ties its input and output to a network connection | High for a shell or script, otherwise Medium |
| Takes the place of a debugger to keep one away | Low |
| Opens a socket for raw network packets in a container | Medium |
| Connects to the Kubernetes control address from a container | Medium for `kubectl`, `curl`, `wget`, shells and scripts; otherwise Low, once an hour |

- It needs root, or the rights `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN` together with the right to read `/proc`. Without them the state shows `unavailable`, and everything else keeps working.
- The engine places small read-only probes (eBPF) in the kernel. The kernel checks each probe before it accepts it. They change nothing, hold up no program, and are gone when the engine ends. No driver is installed.
- `process_monitor.kernel_calls` in the Runtime Watcher evidence shows how many of the 7 checks work, the calls seen and the reports lost.

With the process check on, the engine also reports: a program that attaches to another one like a debugger, a program started from `/dev/shm`, a program that was added to a container after it started, a kernel module loaded from a container, searches for private or cloud keys, data wiped with `shred`, and links to password files.

## Watch documents for encryption

```yaml
modules:
  ransomware:
    settings:
      encryption_threshold: 10
      watch_documents: ["/home/anna/Documents", "/srv/shared"]   # existing folders, full paths
      watch_documents_skip: ["/srv/shared/build"]                # optional
      stop_program: false                                        # see below
```

One alert is raised when files that could be read before hold only random data. It names the folder, the number of files, the time, the new ending and the program if it is known. The name of the new ending does not matter, and a file that keeps its name counts too.

The watch is off until you name folders, because it reads parts of private files: the first, middle and last 4 KB. It keeps only what kind of content that was, never the content or the name. There is no quiet learning time that an attack could use. First it reads each folder once, slowly. Until a file has been read, its ending says what it should hold.

| System | How a change is noticed | The program in the alert |
| --- | --- | --- |
| Linux 5.9 or later, as administrator | At once | Named with each change |
| Windows | At once | Named when the engine sees it with files open that are lost now. Otherwise unknown |
| macOS, network folders, older Linux | The folders are compared every few seconds, large ones less often | Unknown |

- **When it alerts:** critical when one program made `encryption_threshold` files unreadable, or twice as many if the program is unknown. Files that were renamed with an unknown ending but can still be read raise a medium or high alert. Files that were encrypted with a known program such as gpg, or that were overwritten and deleted, raise a medium alert, because people do this on purpose.
- **What stays quiet:** zip and gzip files, photos, videos, builds, git, database dumps, encrypted copies next to the originals, and Office files that are saved again. Files younger than one hour do not count, so a job that writes a dump, encrypts it and deletes it is no alert.
- **Limits:** 64 folders, 50,000 subfolders and 250,000 files. Files over the limit are judged by their ending only. `evidence.documents` shows how many files are known, over the limit, unreadable or only in the cloud, and whether changes were missed.
- **What it cannot see:** a program that writes a correct file header in front of the encrypted data, data that is encrypted and then written as text, encrypted copies with invented names in a different folder than the deleted originals, fewer files than the threshold, and files younger than one hour. [Decoy files](../README.md#opt-in-request-checks-and-canaries) close a part of this gap. Use both.
- On Windows the engine looks for a few seconds at the open files of other programs after the first lost files. Renaming such a file can fail once at that moment.

### Stop the program

With `stop_program: true`, a response rule may end the program in two cases: it made the files unreadable, or a decoy file that it changed is encrypted now. Nothing else of these checks can end a program. Three more things are needed: enforcement is on, a policy for `ransomware` has the action `kill_process` (the preset `safe` has it), and `enforcement.dry_run` is `false`. It is `true` at first, and then the history only shows what would have been stopped. If you use approvals, a person still decides.

The engine ends exactly the run that it saw: number, start time and program file must all fit. It never ends itself, its parent, or system programs such as `explorer.exe`, `systemd` or `smbd`. Linux and Windows only, and only when the program is named. Some files are lost before the stop. `stop_program` in `evidence.documents` says `off`, `no_rule`, `dry_run` or `on`.

## See who encrypts files on a network share

A program on another computer can encrypt a share, and then the file server sees only an address and a user. The module reads two logs:

- **Samba:** add this to the share, and send the lines of `smbd_audit` to the [syslog port](connect-your-systems.md) of 1-SEC. The address must be part of the prefix.

```ini
vfs objects = full_audit
full_audit:prefix = %u|%I
full_audit:success = renameat unlinkat pwrite openat
full_audit:failure = none
full_audit:facility = local5
```

- **Windows:** event 5145 from the event log reader, if you switched on that group.

An alert is raised when one user at one address gives three files the ending of a known ransomware family, or replaces ten files by files with another unknown ending. If files keep their names, only `watch_documents` on the file server can see it. Then that alert also names the address and the user.

```yaml
modules:
  ransomware:
    settings:
      share_clients_allowed: ["10.0.0.9"]   # a backup or migration server that renames many files
      block_share_clients: false
```

An allowed address can encrypt everything without this alert, so list single servers only. Nobody is blocked unless you set `block_share_clients: true`, and a line that came by syslog never leads to a block, because anybody in the network can send one.

## Get a warning about old or missing backups

```yaml
modules:
  ransomware:
    settings:
      backups:
        - name: laptop
          from: restic
          path: /var/lib/backup-records/restic.json
          match: laptop-anna            # only this computer
          max_age_hours: 26             # 48 if you leave it out
          restore_test_file: /var/lib/backup-records/restore-tested
          restore_test_days: 180        # 0 switches this check off
        - name: nas
          from: folder
          path: /mnt/nas/backup
```

| `from` | What is read |
| --- | --- |
| `restic` | A file with the output of `restic snapshots --json`. Let your backup job write it after each run |
| `borg` | A file with the output of `borg list --json`. `match` is the start of the archive name |
| `folder` | The time of the newest file that is not empty |
| `windows` | The last success in the log of Windows Backup |
| `report` | `backup_status` events that you send, with the name in `asset_id` |

Once an hour the engine compares the last backup with your limit. A missing, old or vanished backup raises a medium alert, at most once a day. A backup that was never restored as a test, or not within `restore_test_days`, raises a low alert once a week. Your own test script proves it: update `restore_test_file` only after the restored files were compared, or send a `backup_status` event with `restore_test_result: passed`.

The engine never opens the backup and needs no password. A source that cannot be read is `unknown`, not missing. If a disk is usually unplugged, the last known time counts. The times are kept in `backup_state_file` (`./data/ransomware-backups.json`). A recent time does not show that the backup is complete or clean. Only a restore test does.

## Report removable storage

Off by default. The engine then reports a USB stick, external disk or SD card that is connected while it runs:

```yaml
modules:
  runtime_watcher:
    settings:
      usb_watch: true
      # usb_allowed: ["0781:5581:1a2b3c4d5e6f7a8b"]
```

- The alert names the maker, the product and a hash of the serial number. The serial number itself is not stored.
- Severity is Low. When `usb_allowed` has entries, devices that are not on it are Medium. To allow a device, copy the `allow_as` value of its alert. An entry without the serial hash allows every device of that model. `serial:HASH` allows one serial number.
- It only watches. It reads no file on the device and blocks nothing.
- Devices that were connected when the engine started are not reported. It checks every 5 seconds, so a very short connection can be missed. A change to these settings needs a restart.
- **Linux:** read from `/sys`. No rights are needed.
- **Windows:** drives with a letter. Maker and product are the names the drive reports.
- **macOS:** new local volumes under `/Volumes`. Only the volume name is known, so `allow_as` is `volume:NAME`, and any device with that name passes. A disk image you open can be reported too; downloaded ones are skipped.
- A device can report any maker, product and serial number. The list keeps out noise, not an attacker who copies them.
- At most 30 alerts an hour. The rest are counted in `usb_watch` in the Runtime Watcher evidence.

## Accept only fixed JSON choices on a route

This 0.7.2 development feature is for Go applications. `guard.RequireJSON` in `pkg/guard` checks a small JSON request before your handler runs:

```go
handler, err := guard.RequireJSON(guard.JSONContract{
	MaxBytes: 256,
	Fields: map[string][]string{
		"format": {"csv", "json"},
		"period": {"day", "week"},
	},
}, createReport)
```

Every field is required, exactly once, with one of the listed strings. Other fields, numbers, objects, arrays, query strings and compressed bodies are refused. The handler receives the original bytes.

- Put it inside a route that already authenticates the caller. It does not check who sent the request.
- Use it only where the JSON object is the whole input. It does not check the path, cookies or other headers.
- It protects only the routes you wrap. The 1-SEC engine does not add it for you and does not count its refusals.
- The limits are 64 fields and 256 KiB.

## Learn whether your application stopped a flagged request

1-SEC analyzes copies of requests, so it cannot see what your gateway did with the original. Your gateway can report it:

```yaml
modules:
  injection_shield:              # llm_firewall and api_fortress accept the same settings
    enabled: true
    settings:
      outcome_sources: ["sensor/edge-gateway"]
      outcome_timeout_seconds: 60
```

After the request event, send an event with the same `request_id`:

```json
{"module":"external","type":"http_response","source":"edge-gateway","request_id":"r-123","details":{"status_code":403,"enforcement_outcome":"blocked"}}
```

Values are `blocked`, `allowed` and `completed`. An alert is raised when a flagged request was allowed, or when reports disagree. Without a report, the result is `unconfirmed`. The gateway must create the request ID itself, and its source must differ from the source that sent the request. The name `sensor/edge-gateway` needs a sensor credential of that name, enrolled for module `external` and type `http_response`. A shared key cannot use a `sensor/` name. If you list a plain source name instead, any holder of the shared key can write it.

### Reading application reports in 0.7.2 development

A flagged request starts as pending. At the configured timeout it becomes unconfirmed. A matching application report can update that result for another ten minutes if the tracker still holds the entry. At the cutoff the request leaves the table. Its last result stays in the counters. Reading status just before the cutoff no longer extends the reporting window.

Requests with the same ID in different tenants have separate entries. Send the same tenant label on both observations. Use a unique request ID for each new request. The tracker holds up to 10,000 entries per module. If it fills, the oldest leaves early and an unanswered request becomes unconfirmed. Check the eviction count when interpreting the totals.

Repeated reports of the same result count once. An allowed or completed report and a blocked report for the same entry leave a conflict. An HTTP status alone cannot establish what happened. These counters describe [application reports](security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#application-receipts), so a blocked count is insufficient to establish an independent prevention rate.

## Verify signed build provenance

```yaml
modules:
  supply_chain:
    enabled: true
    settings:
      provenance_verification:
        public_keys: [/etc/1sec/builder.pem]
        policies:
          - artifact: "myapp-*.tgz"        # * does not cross "/"; the first match wins
            subject: "myapp"               # optional; the default is the artifact name
            builder_id: "https://builder.example/release@v1"
            source_uri: "https://github.com/org/repo"
```

Put the DSSE envelope with its SLSA provenance in the `provenance` text of a `build_artifact` or `artifact_deploy` event, and the artifact's SHA-256 in `artifact_digest`. The module checks the signature, builder, source, name and digest. It alerts when one of them does not match, or when it cannot verify the build.

The digest is the one your event reports, because the engine does not read the artifact. Keyless Sigstore signing is not supported. Use your builder's public key. The check names the repository, not the branch, so a build from any branch or pull request of that repository can pass.

## Follow a signed dataset history

```yaml
modules:
  data_poisoning:
    enabled: true
    settings:
      dataset_lineage:
        public_keys: [/etc/1sec/data-publisher.pem]
        manifest_dir: /etc/1sec/lineage          # one signed envelope per version
        state_file: /var/lib/1sec/lineage.json   # needed to notice rollback after a restart
        require_signed: false
        check_seconds: 60
```

Each file is a DSSE envelope with the payload type `application/vnd.1sec.dataset-lineage+json`:

```json
{"dataset_id":"reviews","version":2,"parent_sha256":"<SHA-256 of the parent payload>","created_at":"2026-01-02T00:00:00Z",
 "source":"publisher","files":[{"path":"train.csv","sha256":"<hex>"}]}
```

Leave out `parent_sha256` for version 1. The folder can hold 10,000 signed versions. With a state file, you can remove the oldest ones after a newer version was accepted; content of a removed version is then reported as unknown instead of as a rollback. The module alerts on a bad signature, a rollback, two versions with the same parent, a gap, and a dataset event whose hash is not the current signed version. Protect the state file like the keys: a person who can delete it can hide a rollback.

For a pipeline with routine revisions, enable `require_signed` and keep the state file. Two complete, unscoped observation-only reports can produce an informational `dataset_signed_revision` when each matches its then-current verified manifest and the second is the direct next version from the same publisher. Without a separate local revision plan, unverified changes still raise a hash-change warning. The module compares reported digests. It does not read the dataset contents. See the [candidate checks](security-updates/2026-12-28-v0.7.2-benign-checks.md) for the exact conditions.

## Match a pre-approved batch of unsigned revisions

For an observation-only feed with an independent change record, the 0.7.2 candidate can compare each report with a local schedule. Use signed lineage when the publisher supports it. An unsigned report can repeat a known hash without proving anything about the actual file.

The following fictional example lists the initial batch followed by one planned replacement. Replace the sample digests with those from an independently approved record. Never build this file from the reports being checked.

~~~yaml
modules:
  data_poisoning:
    enabled: true
    settings:
      dataset_revision_plans:
        temperature:
          tenant_id: example-lab
          reporter: local-import
          source: weather-station
          revisions:
            - lineage_id: morning
              hash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
              record_count: 100
            - lineage_id: afternoon
              hash: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
              record_count: 110
~~~

`reporter` is the event source. `source` is the dataset source inside the details. Use one plan per dataset ID, up to 4,096 plans and 16,384 total steps. Each plan needs at least two entries with unique lowercase SHA-256 digests. The same configuration cannot also use `dataset_lineage` or `dataset_expectations`.

Run `1sec config --validate` before using the schedule. If you set `trusted_data_sources`, it must include the exact dataset `source` for each plan to advance. In the example above, that is `weather-station`. The `reporter` is `local-import`. Names are case sensitive.

When `data_poisoning` is enabled, validation also checks `trusted_data_sources` for datasets and `trusted_rag_sources` for retrieval. If set, each must be a nonempty list of nonblank text names. A malformed list fails validation even if you have no revision plan.

A well-formed list that excludes a planned dataset source produces a warning on standard error. An otherwise valid configuration still exits successfully. Compare the plan with your independent approval record before changing either setting. Validation never grants trust or verifies file contents.

To locate an error, sort dataset IDs in ascending, case-sensitive ASCII order and count from 1. Within that dataset, count revisions from 1 in their listed order. For a duplicate hash, the message identifies both revisions. The diagnostic omits private names and digests.

The first complete report must match the first entry. A repeat of the current entry is harmless. Only a matching next step earns `dataset_planned_revision` at informational severity. Missing or stale data, an extra host or sensor scope, an event-supplied `expected_hash`, a skipped step, an unexpected digest or a return to an earlier step breaks the plan. Normal integrity checks continue. Other findings such as unexpectedly large changes stay independent.

Progress is in memory. On restart, use the last independently verified revision as the first entry in a fresh plan and report it before the next change. A plan has no durable rollback protection. Keep the settings file private even though ordinary configuration displays omit these entries.

## Check Content Credentials on images

```yaml
modules:
  deepfake_shield:
    enabled: true
    settings:
      content_credentials:
        trust_anchors: /etc/1sec/c2pa-anchors.pem
```

The module checks C2PA credentials in JPEG and PNG images that video events carry. It reports trusted, untrusted, altered, unreadable and unsupported credentials. A valid credential shows who signed the image and that it was not changed. It does not show that the content is true. An image without credentials is counted and is not evidence of anything. Certificate revocation and signed time-stamps are not checked.

## Follow Okta sign-ins and sessions

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors
  sources:
    - {type: okta, log_path: example.okta.com, tag: okta}
modules:
  auth_fortress:
    settings:
      session_state: {enabled: true, max_sessions: 20000, expiry_minutes: 720}
```

Set `OKTA_API_TOKEN` to the token of a read-only administrator. The engine reads the Okta System Log every minute. With `session_state`, it alerts when a session is used after it ended, or by a different user. Alerts show a short hash, never the session ID. Set `state_dir`, or a restart reads only the last five minutes.

## Follow accounts after offboarding

```yaml
modules:
  identity_monitor:
    settings:
      account_lifecycle:
        enabled: true
        state_file: ./data/account-lifecycle.json
        max_accounts: 10000
```

The module alerts when a disabled or offboarded account is used, and when a name now belongs to a different account ID. Without an ID, it says that it cannot tell whether the account is the same. When all places are taken, accounts deleted more than 180 days ago make room. If that is not enough, an alert says that new accounts are not tracked.

To report changes from your own directory or identity provider, send these events:

| What happened | `type` | `details` |
|---|---|---|
| Account created | `user_created` | `user_id`, `email`, `name`, `created_by` |
| Account disabled, enabled or deleted | `user_updated` | `user_id`, `mutation_type`: `disabled`, `enabled` or `deleted`, `event_time` |
| Role or permission given | `role_change` | `user_id`, `old_role`, `new_role`, `granted_by` |
| Sign-in | `login_success` or `login_failure` | `user_id`, `username`; for a service account also `account_type: service_account` |

- Use the same kind of ID in `user_id`, `created_by`, `granted_by` and `initiated_by`. With a name in one and an ID in the other, a change to the own account looks like the work of somebody else, and a role that people give themselves is missed.
- `event_time` (RFC 3339) decides the order of the changes, not the time of the event.
- Send `tenant_id` with all events of an account or with none. Each tenant has its own history.

## Limit agent tools by role

```yaml
modules:
  ai_containment:
    settings:
      role_policy_file: /etc/1sec/agent-roles.yaml
```

```yaml
default: deny          # observe: count unknown agents without an alert
agents: {agent-7: reader}
roles:
  reader:
    tools:
      search:          # no value: any target
      fetch: {hosts: [docs.example.com]}
      read_file: {paths: [/srv/data]}
```

Send each call as a `tool_call` event with `agent_id` and `tool` in its details. The module alerts when an agent uses a tool or target outside its role. Roles named in an event are ignored. This check reports the call; your tool runner must refuse it. Only the `target` and `url` fields are checked, not free-form arguments.

## Approve the tools an AI agent may load

```yaml
modules:
  ai_containment:
    settings:
      approved_tools:
        search: "0000000000000000000000000000000000000000000000000000000000000000"   # your own value
```

The value is the SHA-256 of the tool's description, a `|`, and its parameters text:

```bash
printf '%s' 'Search the docs|{"query":"string"}' | sha256sum
```

Report tools as `tool_register` events with `tool_name`, `server_name`, `description` and `parameters` in the details. The module alerts when a listed tool has a different description or parameters, and once for each tool that is not on the list. If a report sends its own `description_hash`, that value is compared instead, so use only reporters you trust. The check does not run or block tools.

## List the sources and people you trust

Each of these lists is optional. Without the list, its alert never appears. Quote every value.

```yaml
modules:
  ai_containment:
    settings:
      allowed_domains: ["example.com"]         # also covers docs.example.com
  data_poisoning:
    enabled: true
    settings:
      trusted_data_sources: ["warehouse"]
      trusted_rag_sources: ["wiki", "handbook"]
  supply_chain:
    enabled: true
    settings:
      pipeline_users: ["release-bot", "alice"]
  cloud_posture:
    enabled: true
    settings:
      resource_baselines:
        "bucket/invoices": "private"
```

| Setting | Event and field | Alert |
| --- | --- | --- |
| `allowed_domains` | `agent_web_fetch`: `domain`, or the host in `url` | `agent_unauthorized_domain` |
| `trusted_data_sources` | `dataset_update`: `source` | `untrusted_data_source` |
| `trusted_rag_sources` | `rag_retrieval`: `sources`, with `retrieved_content` | `rag_untrusted_source` |
| `pipeline_users` | `cicd_event` or `pipeline_run`: `user` | `unauthorized_cicd_change` |
| `resource_baselines` | `config_change`: `resource` and `new_value` | `config_drift` |

Names must match exactly, except that upper and lower case are equal in domains. An event that leaves the field out raises no alert. These checks judge what the event says; they do not stop the action.

## Change the limits of a check

```yaml
modules:
  api_fortress:
    enabled: true
    settings:
      bola_threshold: 20        # different records one user may open
      api_max_rpm: 200          # requests per minute for one address and path
      graphql_max_depth: 10
      graphql_max_aliases: 20
  iot_shield:
    enabled: true
    settings:
      behavior_spike_threshold: 3   # times the usual activity of a device
```

In the 0.7.2 development build, run `1sec config --validate` to check these limits. For enabled modules, validation checks all five fields before opening optional module files. Omit a field to keep its default.

| Setting | Accepted value |
| --- | --- |
| `bola_threshold`, `api_max_rpm`, `graphql_max_depth`, `graphql_max_aliases` | Whole number from 1 through 2,147,483,647 |
| `behavior_spike_threshold` | Positive number up to 2,147,483,647, including fractions such as `2.5` |

Write numbers without quotes. For example, `api_max_rpm: 12.5` fails validation because the module would use 12. The same decimal is valid for `behavior_spike_threshold`. A quoted number, zero, a negative number or an out-of-range value also fails validation. The check leaves the file and the modules' runtime behavior unchanged.

## Read AWS account settings

```yaml
collectors:
  enabled: true
  sources:
    - {type: aws_posture, log_path: "us-east-1,eu-west-1", tag: aws}
```

Supply `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, plus `AWS_SESSION_TOKEN` for temporary credentials. The identity needs only `sts:GetCallerIdentity`, `iam:GetAccountSummary`, `s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock`, `ec2:DescribeSecurityGroups` and `cloudtrail:DescribeTrails`.

Every six hours the engine looks for sensitive ports open to any address, buckets without a full public access block, a root user without MFA, root access keys, and regions without a trail. A refused or failed read marks the scan incomplete. A missing public access block does not prove that a bucket is public.

`GET /api/v1/status` shows the last poll state of Okta and AWS sources under `remote_sources`. Only `current` means that the last poll was complete and recent.
