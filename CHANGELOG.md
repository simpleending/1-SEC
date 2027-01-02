# Changelog

## Unreleased

- New: `1sec ai connect ollama` and `1sec ai connect openrouter <model> --key-file <path>` connect a larger model for a [second opinion on chat messages](docs/local-advisory.md#ask-a-second-opinion-on-chat-messages) in one step. The command says what text goes where, asks for your yes and tries the model before it changes a setting. `1sec ai disconnect` takes it back.
- `second_opinion.key_file`: the OpenRouter key of the second opinion can stand in a file, on every system. Before, only the systemd service on Linux could give it.

## v0.7.2

Released 2027-01-02. The [release notes](docs/security-updates/2027-01-02-v0.7.2.md) give the short version and what to know before you upgrade.

### Checks you can run at once

- New: `1sec check --files` finds dangerous settings in Kubernetes YAML, Dockerfiles, Docker Compose files, CloudFormation templates and Terraform plans before they are used. It gives text, JSON or SARIF, and exit codes for a build. A value that is filled in later is unknown, not fine.
- New: `1sec check --cluster` does the Kubernetes checks on a running cluster, read-only. It never asks for Secrets and starts no other program to sign in.
- The file, cluster and account checks share one reading of AWS policies. A condition that limits nobody does not count as protection, and the default roles of a cluster are judged by what they allow, not by their name.
- The read-only AWS check finds 36 kinds of faults (before: 5), says why each one matters, and prints the AWS commands that fix it. 1-SEC never runs them. A single finding can be accepted with a reason and an end date in `collectors.accepted_findings`. An open port is now rated by whether a public address uses it. **After an upgrade** the AWS account needs more read rights: use the new policy in [Optional checks](docs/optional-checks.md).
- New: `1sec check --aws` shows the last AWS result of the running engine. With `--files`, `--cluster`, `--github`, `--aws` and `--host`, `--format html` writes [a page to read or print](docs/deployment-check.md) and `--format csv` a table for a spreadsheet.
- New: `1sec check tls`, `1sec check ssh` and `1sec check crypto` look at your own servers, certificates, keys and TLS settings. Each result is pass, fail or unknown, with the reason and a fix. An optional schedule (`scan` of `quantum_crypto`) raises one alert per finding. `1sec check --host` has two new checks of the SSH algorithms.
- New: `1sec export cbom` writes an inventory of the cryptography in CycloneDX 1.6, and `1sec export crypto-plan` a plan with the dates of NIST IR 8547. More names of algorithms are recognised, and old ones such as DES, RC4 and MD5 are reported.
- The certificate checks judge only the chain that clients use, and measure the end date against the life of the certificate.
- New: `1sec scan model` reads AI model files (pickle, PyTorch, joblib, NumPy, safetensors, Keras, GGUF and ONNX) without running them, and checks lists of hashes and OpenSSF signatures made with a key. `1sec scan dataset` lists rows of a JSONL or CSV dataset that a person should look at.
- `1sec scan model` follows more hidden forms of pickles, reads joblib files packed with xz and lzma, and never calls a file clean when a part could not be followed.
- New: `1sec check --ai-tools` lists the AI assistants, MCP servers, skills, plug-ins and risky settings [of this computer](docs/host-check.md). It starts no server and shows no key. With `assistant_check`, the engine repeats it and reports a new or changed server, hook or risky setting.
- New: `1sec check mail` looks for fraud in stored mail, `1sec check media` shows what a picture, recording or video says about its origin (C2PA and XMP), and `1sec check domain` shows who can write mail in your name and which look-alike names have a mail server.
- The AWS check also reads the policies of Lambda aliases and versions. Its policy needs `lambda:ListAliases` and `lambda:ListVersionsByFunction`.
- New: [`1sec scan project`](docs/project-scan.md) finds known weaknesses and hostile packages in lock files and SBOMs, and weak places in GitHub build files. Results as table, JSON or SARIF. It can write an SBOM (CycloneDX 1.6 or SPDX 2.3) and check licences against your own list.
- New: `1sec scan secrets` finds passwords and keys in files and in the Git history, and can check each commit. Values are never shown.
- New: `1sec scan image` reads the packages of a saved Debian, Ubuntu or Alpine image.
- Advisory feeds can fetch the public data of OSV and CISA. This is off by default.
- New: [`1sec check --github owner/name`](docs/deployment-check.md#check-a-github-repository) finds risky settings of a GitHub repository, such as an unprotected branch, workflows with write rights, old deploy keys and webhooks without a secret. What the token may not see is reported as unknown.
- `1sec check --host`: closing one port, or dropping broken packets, is no longer taken for a firewall. Firewall rules are followed through their chains, for IPv4 and IPv6 apart: a computer with a public IPv6 address and rules for IPv4 alone fails. Files that apt skips no longer count, and settings in braces are read. Route changes are checked for each network card.
- Signed build provenance in the SLSA v1 format is now accepted from cosign, which puts it in the older statement form. Before, every such file was reported as unverifiable.
- `1sec check --host` reads [the security settings of this computer](docs/host-check.md) on Linux, macOS and Windows and changes nothing. Each result is pass, fail or unknown. The engine can repeat it on a schedule (`host_check`, off by default) and alerts when a check that passed before fails.
- `1sec compliance --framework pci|hipaa|soc2|nist|iso27001` shows [supporting evidence per requirement](docs/host-check.md#see-supporting-evidence-for-a-framework): related modules and their data, host check results and alert counts. It is not proof of compliance.
- New: `1sec export crypto-plan --rules cnsa2` plans the change to quantum-safe cryptography by the dates of CNSA 2.0.
- New: [`1sec check services`](docs/host-check.md#check-database-and-web-servers) reads the settings files of PostgreSQL, MySQL, MariaDB, Redis, Valkey, MongoDB, nginx and Apache, on this computer or in an unpacked image, and names those that help an attacker.
- New: [`1sec check directory`](docs/host-check.md#check-an-active-directory) reads the risky settings of an Active Directory over an encrypted connection, or from its export.
- New: `1sec check --files` reads Terraform source files, not only plans.
- New: [`1sec scan project --licenses`](docs/project-scan.md#list-of-packages-and-licences) shows the licences of Python, Go, Rust, .NET and Java packages too, from the copies on this computer and, with `--ask-registries`, from the public registries. A licence that is not clear stays unknown.
- New: [`1sec scan install npm install ...`](docs/project-scan.md#check-packages-before-they-are-installed), also for pip, looks at what would be installed first. A package that is known as hostile, or that was not checked, is then not installed. For pip it also reads the requirements files first and refuses a line that could run code before the check, such as another package index. Write a place that you trust behind `pip install` yourself.
- New: `1sec scan project --govulncheck FILE` reads what govulncheck found, and says which weak Go functions your code reaches.
- New: `1sec scan project` names packages of npm and PyPI whose name is close to a well-known one.
- New: `1sec scan image` reads layers that are packed with zstd.
- `1sec scan model` reads [TensorFlow models](docs/optional-checks.md#check-model-files-and-training-data) step by step. Before, it only searched them for six names and always said "not fully read".
- New: Releases have a [deb and an rpm package](docs/service.md#the-deb-and-rpm-packages) for Linux on amd64 and arm64, in the signed list of checksums.
- `1sec compliance` also shows [what the checks of AWS, clusters, files and GitHub found](docs/host-check.md#see-supporting-evidence-for-a-framework) for each requirement, with the date of each result. No check is unknown, never a pass.
- New: The engine can repeat the [check of a Kubernetes cluster](docs/deployment-check.md#let-the-engine-repeat-it) every 6 hours and report what is new (source `cluster_posture`, off by default). Single findings can be accepted until a day.
- New: The AWS check and the reader for CloudTrail files can [sign in with a role](docs/connect-your-systems.md#sign-in-to-aws): the role of an EC2 machine, of a container or of a Kubernetes service account. Fixed keys in the environment are no longer needed, and a profile in `~/.aws/credentials` works too.
- Changed: 40 packages that are used a lot, such as `watchdog` and `css-loader`, are no longer reported as look-alikes of others.
- New: [`1sec scan project --min-age-days 7`](docs/project-scan.md#very-new-releases) lists npm, PyPI and RubyGems releases that are only a few days old. Off by default, because it asks the registries.
- New: `1sec scan image` and the local inventory read the package lists of Red Hat, Rocky Linux, AlmaLinux, SUSE and openSUSE without `rpm`.
- New: the AWS check can find [broad rights that nobody used for 90 days](docs/optional-checks.md#rights-that-nobody-uses). Off until you set `unused_rights: true` and give two more read rights.
- New: the AWS check finds users and roles whose [small rights lead to full rights](docs/optional-checks.md#rights-that-lead-to-full-rights), and names the way.
- New: 1-SEC reads QR codes in the pictures of a mail and checks their address like any other link.
- New: `1sec check crypto` reads the certificates in Java and PKCS#12 key stores and in the Windows certificate store. It tries no password.
- New: [`1sec check domain --certificates`](docs/optional-checks.md#see-who-got-certificates-for-your-domain) lists the certificates that issuers gave out for your domain, and with `--remember` only the new ones.
- New: [`1sec check directory --ordinary`](docs/host-check.md#look-at-ordinary-accounts-too) names enabled ordinary accounts that nobody used for 90 days, and people whose passwords never expire. It allows for the days that a domain controller writes the last sign-in late.
- New: [`1sec scan dataset --odd-labels`](docs/optional-checks.md#check-model-files-and-training-data) names rows whose closest texts nearly all have another label. These are hints for a person, and they work for topics, not for opinions.
- New: the AWS check and the reader for CloudTrail files can read [several AWS accounts](docs/optional-checks.md#read-several-accounts), each through a role with an optional external ID. Each finding names its account, and an account that refuses does not stop the others.
- New: `1sec check domain --age` and the setting `mail.domain_age` ask the registry how old a mail domain is. Off by default, because the registry learns which name you look at.

### Programs, files and ransomware

- New: 1-SEC reports new and changed entries that start programs by themselves on Linux, Windows and macOS: services, tasks, sign-in files, registry keys and more. It learns what is there first, then gives one alert for each change, with the owner, the program and its package or signer. Switch it off with `autostart_watch: false`.
- File integrity: ready-made folder lists, a short text difference without secrets, and a sealed record that survives a restart, so changes made while 1-SEC was stopped are reported. A change of an important file is now High, not Critical.
- Watched folders may be links. Alerts and `file_integrity_ignore` use the name you wrote, also for `/var` on macOS. More secrets are hidden in the lines that a file alert shows.
- One change to a file, start entry or sign-in rule gives one alert, and a command that runs again is reported once in 10 minutes.
- On Linux, the kernel checks also cover loaded kernel modules, eBPF programs of others, root rights without a known way, writes into another program's memory, and hidden programs. Where a kernel does not offer one, the status says so.
- On Linux, 1-SEC looks every two seconds at the two settings that make the kernel start a program with full rights. A foreign program there raises a critical alert, also when the command that wrote it ended too fast to be read.
- On Linux, the kernel checks also name a program that read the password file and ended at once. Such a program often raised no alert before.
- Coin miners are found by their command line, and alerts about a program show which programs started it.
- Ransomware: [watch chosen folders](docs/optional-checks.md#watch-documents-for-encryption) for files that become unreadable (`watch_documents`, off by default). One alert names the folder, the number of files and, where the system can tell, the program. `stop_program` can end that program by your response rules.
- `watch_documents` also reads new text and web files and raises one alert when the same ransom note appears in several folders. It knows English notes.
- Ransomware: encryption over Samba and Windows shares is noticed and names the address and the user. `backups` warns about missing, old or never tested backups of restic, borg, Windows Backup or a folder. New files with a known ransomware ending raise an alert.
- New: `chsh` on an account that belongs to a program gives an alert.
- A busy program no longer uses up the alerts for a rule of another tool, such as Tetragon or Falco, and what 1-SEC itself reads raises no alert through such a rule.
- Runtime Watcher follows what a command does with a connection that the shell opens: through pipes, files and variables to the program that gets it. Health checks, start scripts and metrics stay quiet, a program that runs what arrives is Critical, and a file that is sent is reported. Functions, here-documents, arrays and calculations are read as a shell reads them, and no command line can use more than a small share of time and memory. A relay that gives somebody outside a service of this computer, such as the one of Docker, is High.
- Runtime Watcher raises fewer alarms on installers, build tools, database copies and backups, and sees more ways to write the same attack command: shells through Python, set-user-ID files in temporary folders, and libraries forced into other programs.
- Tetragon: a policy that only watches connections gives connection events, not a rule match for each one, and USDT events are read. systemd starting a service is no longer reported as a program without a file.
- A rule of another security tool that matches very often raises at most 10 MEDIUM alerts a minute, and 10 more for programs and files it has not shown in the last 10 minutes. The same match is shown again after 10 minutes. All matches are still kept as events.
- After a second review of the new checks: custom rules find sign-in and web logs whatever their tag; programs that delete themselves are compared with the lists too; linked rule folders are read, and an empty one is reported; the host check no longer takes a block of one address for a firewall, and sees that PAM can still ask for a password over SSH; `windash` changes every option of a value; correlation rules use little memory.
- Runtime Watcher no longer reports a command that only reads or names `/proc/.../fd` or a deleted file as a program without a file. Running such a file is still reported.
- Runtime Watcher can [report removable storage](docs/optional-checks.md#report-removable-storage) that is connected while the engine runs (`usb_watch: true`), with an allow list. It only watches and blocks nothing.
- On Linux, 1-SEC now checks new programs and [who opens password, key and log files](docs/optional-checks.md#who-opens-password-key-and-log-files) by default. It also reports debugger-style access to other programs, programs run from shared memory, new programs in containers, searches for keys and wiped data. Set `process_monitor: false` to turn this off.
- On Linux, 1-SEC now also asks the kernel what [running programs do](docs/optional-checks.md#what-running-programs-ask-the-kernel): links to password files, paths that climb out of a folder, shells handed to a remote computer, and raw network or cluster access from containers. This uses small read-only probes (eBPF) and one new library, `cilium/ebpf`.
- New alerts for commands that weaken a computer: a firewall or system log switched off, a system log erased, hidden program text that is run, a second root account, a system account that can sign in, planned tasks or kernel modules from an open folder, a disk searched for saved passwords, and data hidden in name lookups. On Linux, a decoder or download and the shell it feeds are judged as one command, also inside a script.
- [Optional Linux process notifications](docs/security-updates/2026-12-28-v0.7.2-coverage.md#runtime-watcher) now read each program the moment it starts, so short commands are checked too. This experimental option can still miss a program that ends at once. It now [reconnects after a temporary failure](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#runtime-watcher-reconnects) and keeps the gap visible.
- Use [your own detection rules](docs/optional-checks.md#use-your-own-detection-rules) in the open Sigma format, including rules that count events. `1sec rules check` shows which rules can be used and why others are refused. A rule raises an alert and never blocks.
- Compare started programs and changed files with [lists of known malicious files](docs/optional-checks.md#look-for-known-malicious-files). Your own YARA program can check them too. Both are off until you name a list.
- A policy of your own can [stop such a program and move its file away](docs/optional-checks.md#look-for-known-malicious-files). It is off by default, moves no file of the system or of a package, and can be undone while the engine runs.
- New: [`1sec service install --full`](docs/service.md#a-linux-service-that-can-see-and-stop) gives the Linux service the rights for the kernel checks, for home folders and to see who changed a file, and to stop a program if your settings allow it. The normal service stays as it is and now says what it cannot see.
- New: on Windows, `1sec service install --full` lets Windows [record each program start](docs/optional-checks.md#short-programs-on-windows). 1-SEC then also sees programs that end at once. The old settings are put back when you leave it.
- A policy for known malicious files now also acts on a program that was just started. Before, it only acted on changed files.
- Checksums in your [threat feeds](docs/optional-checks.md#match-threat-feeds) are now also compared with started programs. Such a match only tells you: nothing is stopped or moved.
- A changed list in `known_bad_files` is used within about a minute, without a restart. A broken new list leaves the last good one in use.
- New: [`1sec usb block`](docs/optional-checks.md#block-new-usb-storage-on-linux) keeps new USB sticks, disks and card readers from being used on Linux. What is connected stays allowed, and `1sec usb allow` ends the block.
- On Windows, `1sec service install` no longer fails when a virus scanner reads the new files at that moment.
- A folder in `watch_documents` or `canary_dirs` that is missing or closed no longer keeps the engine from starting. One alert names it, and the watch begins when the folder can be read. A disk or share that went away and came back is watched again within seconds.
- New: [`1sec isolate`](docs/isolate.md) cuts a computer off the network for a limited time. The system itself ends it, and a trial of two minutes comes first. Off until the settings allow it, and only a person can start it.
- New: [`1sec restore`](docs/restore.md) finds ZFS and snapper snapshots, Windows shadow copies, and copies of restic or borg, and copies the files into a new folder.

### Logs, sign-ins and clouds

- New: the optional source `windows_events` reads the Windows event logs directly: scripts, program starts, services, tasks, accounts, Kerberos, Defender, Remote Desktop and Sysmon. `1sec status` shows missing rights, missing records and auditing that is off.
- Windows event logs: 1-SEC keeps its place when a log is cleared, reports logs that are turned off, hides passwords in script excerpts, and judges tasks and services that fetch through Windows' own programs.
- Windows domains: a second domain controller and a single old program with RC4 no longer raise a Critical alert. Copies of the directory without an address and AS-REP roasting are reported. Failed NTLM sign-ins that a domain controller checks for other computers (4776) are read.
- New: the `json` collector reads Azure, Entra, Google Cloud and Kubernetes audit logs, delivered CloudTrail files (also `.gz`), and GuardDuty and Security Hub findings. Cloud Posture checks Kubernetes audit records for anonymous access, risky rights, privileged pods, sessions, secret reads and removed network policies. Input over a limit is counted in the status.
- New: the source `aws_s3` fetches [CloudTrail and GuardDuty files from an S3 bucket](docs/connect-your-systems.md#cloudtrail-files-in-an-s3-bucket), for all accounts and regions in it. After a stop it reads on where it ended.
- Fixed: failing calls to Keycloak or Entra ID raise the alert for a silent source, as those to Okta, GitHub and AWS do.
- Audit records of clouds and clusters never lead to a block or any other action on this computer. Azure changes to roles, firewalls and storage are judged by the request in the first record. Files that grow are not read twice.
- Fixed: behind a proxy that you trust, web logs name the visitor or nobody, never the proxy. Values of more secret header names stay out of events, and every bearer token of a request is checked.
- New: web logs of IIS, HAProxy, Caddy, Traefik, Envoy and nginx (JSON). The visitor's address is taken from a header only when `trusted_proxies` names the proxy.
- Injection Shield also checks the name of the visitor's program in web logs, where `${jndi:...}` attacks often stand.
- Samba audit lines are no longer read as sign-ins because of a file name.
- New: `containers: [name]` on a source of the type `nginx`, `haproxy`, `auth` or `json` reads [what Docker containers print](docs/connect-your-systems.md#logs-of-docker-containers).
- New: [sign-ins and identities](docs/identity.md). 1-SEC reads Keycloak and Entra directly, and more of Okta. It reports sign-ins from a new country with a new device, removed second factors and accounts that nobody uses. `1sec check --accounts` looks at the accounts of this computer and of AWS, and `1sec check --passwords` looks up password hashes in a public list of leaks. After an approval, 1-SEC can end sessions, suspend a user or ask for a new password at Keycloak and Okta.
- New: [`programs` of the `journald` source](docs/connect-your-systems.md#sign-ins-from-the-systemd-journal) reads the sign-ins of Postfix, Dovecot, PostgreSQL, MySQL, MariaDB, OpenVPN, vsftpd and ProFTPD from the systemd journal. Off until you name them.
- New: the source [`macos_signins`](docs/connect-your-systems.md#ssh-sign-ins-on-a-mac) reads SSH sign-ins on a Mac from the log of macOS. Off until you add it.
- New: refused and accepted [sign-ins at Microsoft SQL Server](docs/connect-your-systems.md#the-event-logs-of-windows) from the event log of Windows, with the group `sqlserver` of `windows_events`. Off until you name it.
- New: [`1sec check --accounts`](docs/host-check.md) also reads Microsoft Entra ID: last sign-in, second factor, administrators and the age of app secrets. Not yet tried with a real account.
- New: after an approval, 1-SEC can [end the sessions of a person or turn the account off at Entra ID](docs/identity.md#end-sessions-or-stop-an-account). Off until you set it up. Not yet tried with a real account.
- New: what Microsoft finds after a sign-in, such as a fake page between the person and Microsoft or a stolen session, has its own alert. The app of the source `entra` needs `IdentityRiskEvent.Read.All` for it.
- New: the source [`office365`](docs/identity.md#microsoft-365) reads the audit log of Microsoft 365 and reports mail rules that hide or send away mail, rights to mailboxes and links that open files to everybody. The `json` collector reads the same records from exported files. Off until you add it, and not yet tried with a real account.
- Fixed: a whole JSON file that starts with a byte order mark, as PowerShell writes it, is read.
- Fixed: accepted sign-ins of Dovecot 2.4 were not read, because it writes them in other words.
- New: the source `auth` and the syslog input also read [sign-ins of PostgreSQL, MySQL, MariaDB, Dovecot, Postfix, OpenVPN, vsftpd and ProFTPD](docs/connect-your-systems.md#sign-ins-of-databases-mail-vpn-and-ftp-servers).
- Fixed: an address on your list, or from a special-use range, no longer raises one alert for each event. It is told again after a minute, or after ten minutes.
- Fixed: two sign-in services with different delays no longer reset each other's count of wrong passwords.
- Fixed: a Windows sign-in that was logged while others were read could stay unread until the next one. After a restart of the Windows log service, reading goes on where it stopped.
- Fixed: guessing one of two accounts with the same name still gives the High alert when the guess works. A flood of invented names no longer hides slow guessing of one account.
- Fixed: guessed codes, stolen model keys and forged tickets are counted per account, whatever the spelling. Entra's all-zero user ID no longer joins different people into one.
- Another spelling of a user name, or the mail address in its place, no longer hides a strange sign-in, a removed second factor or slow password guessing. A person is known by the ID of the sign-in service. Linux accounts stay case-sensitive.
- Actions at Keycloak and Okta are offered only for the account that attacks, never for the person under attack. If that account is not certain, no action is offered.
- After a pause, late events of our own readers are judged by the time at which they happened. Expired tokens and sessions no longer count as guessed passwords.
- Entra events now carry the `provider` `entra`. If one of your own rules asks for `azure` there, change it.
- New: [one alert when a log source stops](docs/source-coverage.md) or cannot be read, and one when it is back. This is on by default. Set `expect_every` for the logs that matter to you.
- Sessions: a browser that changes between IPv4 and IPv6, or gets a new IPv6 address in the same network, is the same place. Impossible travel needs two known countries. A token counts as stolen when three networks use it within an hour. Before, the count never ended, so every phone reached it. An API key on several servers is Medium.
- Nginx and Apache log: a name with spaces or a quote can no longer hide a request from the reader. The name of the website may stand before the address. When several addresses are listed, nobody is named, because the visitor can write the first one. Sign-in log: messages of PAM name the right person and address, and a name that somebody types cannot turn a refused sign-in into an accepted one. Log files that were packed or renamed before they could be read are counted as missed. Of files that are deleted already, 1-SEC can only count those still there.
- Creating many accounts from one address raises one alert, then another one at ten times as many or when it looks more serious. Before, every further account raised its own. Keycloak's `realm-admin` counts as an administrator role.
- An address in an AWS or Kubernetes audit log is no longer scored, and so never blocked on this computer because of those records. A score that was reached is reported once a minute, not for every event.
- Sign-in log: `sudo` from a script without a terminal is no longer reported as refused, which raised a HIGH alert. Lines of other programs in that file no longer mark the reader as impaired.
- `log_path` of a file collector can be [a pattern](docs/connect-your-systems.md#follow-files-that-get-a-new-name) such as `winlogbeat-*.ndjson`, for programs that give each new log its own name.
- When a log is replaced several times before it can be read, the engine warns that lines were missed. Before, it showed the reader as fine.
- The nginx reader also reads requests that are no valid HTTP, for example those of scanners.
- New: [`POST /api/v1/events/lines`](docs/connect-your-systems.md#send-plain-log-lines) takes up to 5,000 plain log lines in one request, as Vector, Fluent Bit and Fluentd send them.
- SSH sign-ins that arrive by syslog now name the user when the account exists. Before, only the address was known.
- On Linux, the new [`journald` collector](docs/connect-your-systems.md#sign-ins-from-the-systemd-journal) reads sign-ins on systems without `/var/log/auth.log`. It trusts only what the journal itself says about the writing program. `1sec up` without your own settings uses it when there is no sign-in log file.
- An ordinary `sudo` line in the sign-in log no longer raises a high alert about an unknown person. The alert is low, and it names the person and the command. A refused `sudo` stays high. Passwords in the command are hidden before the record is stored.
- New: [decoy accounts](docs/identity.md#decoy-accounts). Every sign-in attempt with an account that nobody uses is an alert.
- New: `service_account_memory` keeps what service accounts usually do over a restart.
- Fixed: one SSH try with an unknown name was counted twice, the second time without an address, because sshd writes another line when the visitor leaves. One try with a refused account counts once too.
- Fixed: an SSH try with an account that `AllowUsers`, `DenyUsers` or the like keeps out now counts with its address.
- Fixed: events of a packed log could be read twice if the log was written again at the moment that it was read.

### Networks, threat lists and plants

- New: [firewall and network logs](docs/network-logs.md). The sources `firewall` (UFW, iptables, nftables), `suricata`, `zeek`, `netflow` (NetFlow v5, v9 and IPFIX) and `vpc_flow` (AWS) are read, and a stopped scan gives one alert, not one for each packet. They only observe and never block.
- New: connections and sign-ins of [FortiGate and Cisco ASA](docs/network-logs.md#fortigate-and-cisco-asa), from syslog or a file. Only tested with published samples.
- New: the syslog input takes [TLS connections](docs/network-logs.md#syslog-over-tls) (`syslog.tls_port`), also with certificates of the senders.
- `blocked_countries` and `geo_mode` of `network_guardian` now work for the addresses in your logs, with [a country file that you download](docs/network-logs.md#visitors-from-countries-that-you-do-not-expect). Before, they only compared events that named a country.
- New: plants and devices. 1-SEC can [remember the devices](docs/optional-checks.md) in your network logs (`1sec devices`), learn who talks to each controller and report new partners, check which zones may talk to each other, and raise an alert when a value is written outside your own limits. It reports and does not stop an order.
- New: [security advisories](docs/optional-checks.md#check-devices-against-an-inventory-and-vendor-advisories) are also compared with the devices that your network logs show (`device_list` with `csaf_advisories`), not only with your own file.
- New: one alert when [a device that you named as important goes silent](docs/optional-checks.md#hear-when-an-important-device-goes-silent) (`important_devices`).
- One sender that gives a dangerous order to many controllers raises one alert at once and one sum that names the others.
- What 1-SEC learned about a controller stays with its address when another device claims that address. Plants with public addresses are judged by the `zones` setting.
- Full device and contact lists stay useful, and an alert says when the device list is full. A new device list raises no new-device alerts from network logs on its first day.
- New: with [Suricata or Zeek](docs/network-logs.md), an own server whose certificate becomes valid only later gives an alert, and with Zeek also a server in the internet whose certificate no known authority signed.
- Suricata and Zeek sources also read industrial records: Modbus, DNP3, CIP, MQTT, DHCP and ARP from Suricata, and Modbus, DNP3, DHCP, S7, CIP, BACnet and OPC UA from Zeek. Some need the free add-ons of CISA. An existing source can raise new alerts because of this.
- Version ranges in the advisories of device makers are compared now. A device that was `unknown` can become `affected`, `fixed` or `version_not_listed`.
- Network Guardian reports a computer that looks up many names that do not exist. Threat lists can also hold names, TLS fingerprints and checksums, and can be downloaded on a schedule.
- Threat lists: loopback, multicast, broadcast and common names are never used, and private addresses only from your own files. The status counts what was left out. A redirect no longer passes on the address of the list.
- Firewall logs: what the server itself sends is no longer taken for a scan, and one sweep gives one alert. A block `duration` above 3650 days is shortened with a warning.
- Blocks: optional longer blocks for repeat offenders, blocks of an IPv6 /64, and a block list for other firewalls at `GET /api/v1/blocks.txt`. `1sec enforce undo` also ends a block from before a restart.
- Windows: a block is reported as failed while Windows Firewall is off for the network in use. Before, the rule was made, blocked nothing and was reported as a success.
- New: threat lists from a TAXII 2.1 collection or a MISP server (`kind: taxii` or `misp`), and downloads with a key. STIX patterns that join several addresses, names or checksums with OR are used too.
- IoT & OT Shield spends less time on [inventory reports](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#inventory-reports) with no firmware digest or short status labels. Dataset tracking also avoids redundant decoding for [reported changes](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#repeated-dataset-updates) while preserving warning text and planned revision notices.
- New: `threat_feed.downloads` reads the addresses that your own CrowdSec blocks (`kind: crowdsec`).
- New: `1sec enforce block` blocks an address or an IPv4 range by hand, and `enforcement.ipv4_block_range` can widen a block when several addresses of one network attack. Both can be undone. **Before you go back to an older version**, undo the blocked ranges: the older version does not know them.
- New: `maker_files` of `iot_shield` names the makers of network cards from a list that you download.

### Websites and APIs

- API Fortress reports a card number in an answer only when its check digit is right.
- New: [ask 1-SEC before a web request passes](docs/web-and-api.md). nginx, Caddy, Traefik and Envoy can do this (`web_door`). It is off by default and only reports until you choose the paths and rules to refuse. nginx and Caddy do not send the body, so attacks in forms or JSON are not seen there. While `enforcement.dry_run` is true, it refuses nothing. `1sec status` shows what it did.
- The web door can also refuse addresses that 1-SEC has blocked and ranges of your own (`refuse_addresses`), limit the requests of each visitor to a page (`limits`), and follow [simple rules of your own](docs/web-and-api.md#refuse-by-address-by-number-or-by-your-own-rule) (`deny`). All three are off by default.
- New: the web door can limit [each signed-in person](docs/web-and-api.md#refuse-by-address-by-number-or-by-your-own-rule) by a cookie or head line (`by`), refuse visitors by country (`countries`, `not_countries`, with a file that you download) and refuse large requests (`larger_than_kb`). Of the cookie only a hash with a changing key is kept. nginx and Caddy need one new line of the guide for the size.
- 1-SEC names two more old holes that scanners still try: ProxyShell and ProxyNotShell in Exchange, and the Citrix gateway hole CVE-2019-19781. The web door can refuse them.
- Somebody who searches a website for holes no longer fills your alert list. After ten alerts for one address, 1-SEC tells you only about another kind of attack, a higher severity or the first one that was answered. The same attack again from one address raises no second alert within an hour. All attacks stay in the events. If a gateway of yours lets requests pass because it finds no alert, let it [ask about each request](docs/web-and-api.md) instead.
- The web door also sees when somebody uses a web shell, and can refuse it (`web_shell_command`). One word alone, such as `?c=hostname`, is only MEDIUM, because it can be an ordinary value.
- Fixed: a script inside an uploaded file raised two alerts. It is one now.
- New: the exposure inventory reads [macOS](docs/exposure-inventory.md#local-inventory-support) itself: its version, the programs in `/Applications` and the packages of Homebrew. The public data has no advisories for them, so they are compared with feeds of your own.
- New: `1sec scan project --usage` says [where your own source imports](docs/project-scan.md#where-your-source-uses-a-package) a package with a finding, and for Go which weak function it calls.
- New: the web door can [ask the browser for a small sum first](docs/web-and-api.md#ask-the-browser-for-a-small-sum-first) (`human_check`), for every visitor of a page or only for busy ones. It uses no outside service. It stops simple programs, not every program.
- The web door unpacks gzip and deflate bodies before the search. For other packings and character sets `when_unsure` decides. Every head line and cookie name is searched for unmistakable attack texts.
- Passwords, keys and tokens in forms, bodies and addresses do not reach the events of the web door.
- Fixed: a padded GraphQL request could pass a blocked page, and a few addresses could keep the web door busy. `block` also covers the page that `X-Original-URL` or `X-Rewrite-URL` names.
- New: [`1sec api test`](docs/web-and-api.md#test-your-own-api) asks your own API whether its protected routes answer without a sign-in, with a wrong token or to a second test user. It only reads, and asks only the address that you give.
- New: `1sec api list` shows the routes of your application, and `1sec api check` reads an OpenAPI file. A route that answers without the sign-in that the file demands is reported, and so are fields that the file does not name.
- API Fortress: limits for GraphQL (now 25 levels, and 50 times the same field under other names), limits and order for business steps (`flows`), and an alert when one answer holds 50 or more mail addresses or phone numbers.
- Fixed: routes of your OpenAPI file are no longer joined into `{name}`, and GraphQL limits also hold for very deep, doubled and form-encoded queries.
- Injection Shield finds more kinds of web attacks: packed objects, prototype pollution, template and header injection, remote includes, hidden folders, files inside forms, and database errors in answers. One log line gives one alert, not two.
- New: exceptions for single web rules by path and parameter, with a reason and an end date.
- A visitor is not blocked for plain records. A mistyped password or a page with an error no longer adds to the score of an address, only what a module found does. A flood alert names no address, because the next visitor has nothing to do with it.
- Admin pages without a sign-in: the sign-in page itself, its pictures, and answers such as "not found" or "sign in first" are no longer reported. An address that only looks like one of these, such as `/admin/users?next=/login`, still is. A sign-in by ssh no longer counts as one on your website. One alert per visitor and hour, and another when it gets more serious.
- A sign-in address that hands out its own tokens is no longer a Critical data leak. Other secrets in the answer still are, and so are tokens at any other address and the tokens of many people at once.
- Injection Shield and API Fortress recognise [web attacks in more spellings](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#web-attacks-in-unusual-spellings) and stop flagging version numbers, signed links, ordinary shop cookies and code names in articles. A finding in a compressed body is Medium at most. A sign-in token in a request is Medium instead of High.
- [HTTP input checks](docs/security-updates/2026-12-28-v0.7.2-coverage.md#http-coverage) handle repeated header values, structured form fields and partial input. Checks still depend on the decrypted request fields the application supplies.
- API Fortress now checks [OpenAPI 3.1 request conditions](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#openapi-request-contracts), dependent fields and schemas, array positions and membership, property names and patterns, and numeric increments. It also checks remaining fields and array entries after successful branches. An uncertain condition leaves the branch unchecked.
- API Fortress now distinguishes [OpenAPI 3.0 and 3.1 null values](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#optional-values-in-request-forms). In 3.0, `nullable` leaves the other rules in effect. For 3.1, replace `nullable: true` with an explicit null type if the form accepts it.
- [Application receipts](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#application-receipts) now expire at the same cutoff regardless of when the dashboard reads the counters. A late report can no longer revise an expired total, and reusing an expired ID creates a new entry.
- Reading supplied HTTP headers now uses less temporary memory when sorting field names and handling repeated values. Field order and size limits stay the same.
- Fixed: when the time of a chat check ran out on a busy server while it read old messages, a finding in the newest message could be lost. It is now kept.
- Fixed: pages such as `/environment` or `/trace-my-order` no longer raise the alert for an open debug page, and neither does a scanner that is refused. An open one is now found in web logs too, once a day. Missing head lines of a whole site give one alert a day.
- New: 1-SEC can notice [a copy of your sign-in page](docs/web-and-api.md#copies-of-your-sign-in-page) that still uses files of the real one. Off until you name the files.

### AI models, chats and assistants

- New: `1sec alerts explain <id>` asks the AI model that you connected what an alert means. It is off by default, starts only when a person asks, and changes nothing. `--show-prompt` shows what would be sent and sends nothing.
- New: [`1sec incidents explain <id>`](docs/local-advisory.md#ask-about-a-whole-incident) asks the same model about a whole incident. It gets the worst and newest alerts that fit, and the output says how many did not.
- Cloud models for `1sec alerts explain`, `1sec incidents explain` and `1sec ask` now also work on macOS, Windows, in Docker and on Linux without systemd. The key stands [in a file of its own](docs/local-advisory.md#keep-the-key-of-a-cloud-model-in-a-file), and 1-SEC sends nothing if other accounts can read it. Not tried with a real account. The other uses of a cloud model still need Linux with systemd.
- `1sec alerts explain` replaces every name that an alert took from its event before it asks a cloud model, including computers in network paths, names of resources, roles and policies in AWS alerts, and saved names of controllers.
- Data Poisoning Guard: `allowed_model_formats` and `allowed_model_publishers` (off by default) limit which models may be used. The answers of a model are compared while it runs. Ordinary retrieved text no longer raises a Critical alert, and hidden code in newer pickle files is found. Text in the `signature` field no longer counts as signed.
- New: `1sec agent-hook` lets Claude Code, Codex and Cursor [ask 1-SEC before a tool call](docs/ai-agents.md), and `1sec mcp-gateway` stands in front of a local MCP server: allowed tools, approval of new and changed tools, and a record of calls. Both watch by default. `1sec agents` shows agent sessions and pauses one.
- New: the MCP gateway also [stands in front of remote servers](docs/ai-agents.md#gateway-for-an-mcp-server) with `--url`. The token comes from an environment variable, and the gateway accepts only HTTPS and follows no redirect to another address.
- New: the chat check [reads files and pictures](docs/chat-check.md#files-and-pictures-in-a-chat) that LiteLLM sends inside a request, for orders to an assistant. It never fetches an address.
- Files that people upload are also checked for orders in their visible text: PDF, Word, PowerPoint, Excel, OpenDocument and plain text. Before, only hidden text was read. Some PDF files with letters written as numbers were misread; that is repaired.
- `1sec check --ai-tools` also reads the text of skills and names those that tell the assistant to keep something from you, drop its task or carry data away.
- New: the MCP gateway also reads what tools answer. It reports texts that give orders to the assistant, and keys or personal data, and can hold the answer back or hide the values (`--planted-orders`, `--private-data`).
- New: `ask: true` in the role policy lets a person decide about each call of a tool, in Claude Code and for commands and MCP tools in Cursor.
- AI agents: the role policy can limit argument values, calls per hour, and sending after an agent read outside text. With `allowed_mcp_servers` you name the servers that may be used. An unknown remote MCP server alone is no longer Critical.
- New: [a verdict on a prompt or an answer in the same call](docs/chat-check.md) with `POST /api/v1/chat/check`, also as a guardrail for LiteLLM. It is off by default and starts by observing. It can mask keys, cards, IBANs, national numbers, mail addresses and phone numbers, and put them back in the answer.
- LLM Firewall: your own words, patterns and topics for each app, team or key; checks for answers that go to a page, a shell, a database or a terminal; and limits for requests, tokens and cost. `token_budget_per_hour` alerts once an hour for each person. Ordinary "et al." citations no longer raise an alert.
- New: your own model can [judge chats for harm, unwanted topics and unsupported answers](docs/chat-check.md#questions-to-your-model). It only warns until you set `block` for a kind of harm or a topic. Then the chat waits for the model for a limited time, and you choose what happens without an answer. Off by default.
- New: your own model can also [find names, street addresses and dates of birth](docs/chat-check.md#names-and-addresses) in a chat. You choose for each kind whether 1-SEC only reports it, puts a placeholder in its place, or refuses the text. Off by default. A model misses some and marks some wrongly.
- Chat check: long prompts are read about four times faster, and one person cannot hold up the others. Through LiteLLM, limits count for the user of the key, not for the `user` field of the request. Set `X-OneSec-Caller: application` when only your own application has a key.
- API Fortress and AI Agent Containment share the list `allowed_mcp_servers`. One request for an MCP server gives one alert, and it never shows the query.
- New: [`1sec mcp`](docs/ai-agents.md#let-an-assistant-read-1-sec) lets AI assistants read alerts, incidents, module activity and log sources over the Model Context Protocol. It only reads.
- LLM Firewall judges certificates, program text and other parts of long texts without sentences by their words alone. Before a second opinion is asked, more kinds of secrets are hidden, also where the text is cut.
- Go applications can [accept only fixed JSON choices](docs/optional-checks.md#accept-only-fixed-json-choices-on-a-route) on a route with `guard.RequireJSON`. The developer adds it per route. The engine does not add it.
- LLM Firewall alerts now say when [only the chat classifier](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#alerts-from-the-chat-classifier-alone) flagged a message. Severity is unchanged.
- The LLM Firewall classifier raises [far fewer false alarms on requests and documentation](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#the-new-classifier) and finds more attempts to take over an assistant. Long chat texts still raise some. On 8,000 ordinary requests it flagged 4 instead of 259. On 498 attacks of a familiar kind it found 459 instead of 314. It misses about a third of the attacks from sources it has not learned from. The program grows by about 2 MB.
- LLM Firewall can ask your own AI model for a [second opinion on unclear chat messages](docs/local-advisory.md#ask-a-second-opinion-on-chat-messages), on the same machine or through OpenRouter. It is off by default because it shares message text. Its answer can add a medium warning and never blocks.
- LLM Firewall flags [orders to drop earlier instructions](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#orders-to-drop-the-task) in four languages and reads [disguised messages](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#disguised-messages).
- [Pre-approved dataset revisions](docs/security-updates/2026-12-28-v0.7.2-coverage.md#dataset-changes) can match a local schedule that pins the reporter, tenant, source, digest, record count and order. A report cannot approve its own change.
- [`1sec config --validate --explain-ai`](docs/local-advisory.md#review-ai-sharing) shows which AI advisory routes are declared, what event fields they may receive and where forwarding is possible. Help searches for triage and deep analysis now cover local and external choices.

### Mail

- Mail: one crafted message or a very large record can no longer stop the messages behind it, large DMARC reports need little memory, and slow attachments have a fixed limit. Records that are too large for the engine are shortened, marked and counted for every source.
- New: the optional source [`mail`](docs/connect-your-systems.md#read-mail-from-a-folder) follows a Maildir or a folder of `.eml` files. Deepfake Shield reports your own domain used without proof, look-alike names and links, a colleague's name on another address, risky attachments and media marked as made by AI.
- New: the source `imap` reads new mail [from a mailbox on a mail server](docs/connect-your-systems.md#read-mail-from-a-mailbox), for mail that is with a provider. It changes nothing in the mailbox.
- New: 1-SEC can [move surely forged mail](docs/connect-your-systems.md#move-forged-mail-out-of-the-inbox) from the inbox to the folder `1-SEC suspicious` over IMAP (`move: true` and the action `move_mail`). Off by default, at most 20 an hour, and `1sec enforce undo` puts a message back.
- New: with `mail.watch_domains`, 1-SEC [looks once a day](docs/optional-checks.md#let-the-engine-look-once-a-day) for new look-alike names of your domain that can receive mail, and for SPF, DMARC and MTA-STS records that became weaker. Off by default.
- New: a short link in a mail gives an alert only together with another sign, such as a failed sender check. 1-SEC never opens the link.
- The alert "AI-Generated Phishing Detected" is now called "Message With Phishing Signs". It is Medium from words alone, High when the sender check failed, and never Critical. Its type `ai_phishing` is unchanged.

### Alerts, incidents and daily use

- New: alerts can open [issues in Jira](docs/connect-your-systems.md#incidents-in-pagerduty-and-tickets-in-servicenow-or-jira), in the cloud or on your own server (`type: jira`). One issue for each alert, with an hourly limit. Tested with a stand-in, not with a real account.
- New: `1sec service install` lets systemd, launchd or Windows [start 1-SEC and keep it running](docs/service.md). It shows every step first, only warns until you change the settings, and can be removed completely. `1sec up --log-file` writes a log with a size limit.
- New: a recipe for deb and rpm packages in `packaging/linux`. Installing a package starts nothing.
- New: `GET /api/v1/metrics/prometheus` gives the numbers of the engine to Prometheus. It always needs a key.
- The packaged systemd unit is stricter and can read sign-ins from the journal.
- New: alerts carry the numbers of known attack techniques in `metadata.techniques`, from MITRE ATT&CK 20.2 and, for AI systems, MITRE ATLAS. `1sec modules techniques` [lists them](docs/module-status-meaning.md#see-which-attack-techniques-alerts-can-name) and can write a file for the ATT&CK Navigator. Numbers that MITRE withdrew, such as T1562, were replaced.
- CEF and LEEF records name the resource that an alert is about: `cs2` with the label `resource` in CEF, `resource` in LEEF.
- New: keep a checked false alarm quiet with `1sec alerts ignore ID --for 30d --reason "..."`. The alerts are still saved and counted, and every exception ends by itself.
- New: search stored events and alerts by time, address, user, type, severity and text: `1sec events search` and `1sec alerts --since 7d --ip ...`. Who searched the events is in the audit trail.
- Fixed: names in alerts and reports no longer keep signs that turn text around or control a terminal. An attack chain keeps the tenant of its alerts, so "related alerts" finds them.
- New: [`1sec incidents`](docs/connect-your-systems.md#follow-an-attack-chain-as-one-incident). An attack chain opens an incident, and later alerts about the same person, computer or public address join it. An incident can be closed, opened again and saved as Markdown or HTML. `1sec incidents assign` names who works on it.
- Fixed: an attack chain now names its alerts, so the related alerts of a chain are found.
- An alert after the engine was killed or crashed, and an optional call to your own monitor while it works (`alerts.alive_url`).
- Choose how long events, alerts and archive files stay. The defaults do not change.
- Options such as `-urlcache` stay readable in the command line of an alert. They were taken for a user name and hidden.
- One cause gives a few alerts: too many requests, scans of a network, a busy service account, a website without TLS 1.3, files with high entropy and a script that makes accounts raised one alert for every event.
- An import of staff accounts no longer makes each person look invented. A build step that only downloads a file is no longer suspicious. One that runs the download, takes it from a bare address in the internet or sends a key of the build server along is.
- Webhook addresses, which can hold a secret, are kept out of the log, stored records and settings replies.
- `1sec up`, `1sec doctor` and `1sec config --validate` name settings of the modules that 1-SEC does not know (those of the AI engine excepted), and outputs that cannot send. An unknown preset is an error. Your settings from 0.7.1 keep their protection after an update.
- Kubernetes: the engine starts again with the Helm chart. It could not close the folder of the volume, which belongs to root, and stopped. It now keeps its events in the folder `store` on the volume, and says what to do when a data folder belongs to another account.
- The engine reaches its built-in event bus without a network connection. A tool that reports connections to 1-SEC could make it report on itself without end.
- Alerts that were waiting to be stored when the engine was killed are in the alert list after the next start, not only after the second one.
- The systemd unit starts the engine again after a crash. `1sec uninstall` reminds you that timed blocks end only while the engine runs.
- Email: after a grouped message the next alert waits for the group too, unless it is more serious. `1sec enforce webhooks stats` shows the last error of each alert output.
- [Send alerts to a log system](docs/connect-your-systems.md#send-alerts-to-a-log-system-siem) with `alerts.outputs`: syslog over UDP, TCP or TLS in CEF, LEEF or JSON, Splunk HTTP Event Collector, and Elasticsearch or OpenSearch. The server may be inside your network. It is off by default and set only in the settings file.
- [Alerts by email](docs/connect-your-systems.md#alerts-by-email): an `email` output sends alerts over SMTP with required TLS. The first alert goes at once, later ones are grouped, and an hourly limit applies.
- New: `report: weekly` or `daily` at an email output adds a [regular report](docs/connect-your-systems.md#alerts-by-email). It counts the alerts by kind, names what is still open, and comes on quiet days too.
- New: alert outputs for [PagerDuty and ServiceNow](docs/connect-your-systems.md#incidents-in-pagerduty-and-tickets-in-servicenow-or-jira). PagerDuty also follows when an alert is acknowledged, closed or reopened. ServiceNow gets one ticket for each alert, also after a lost answer. Both have an hourly limit for each severity. Tested against stand-ins only.
- Fixed: an alert that was closed while PagerDuty did not answer no longer calls anybody afterwards, reminders about an alert stay in its incident, and a failed search at ServiceNow no longer leads to a second ticket.
- The terminal dashboard shows delivery counts on a busy engine, and those of alert webhooks. Before, they became "unknown" after about 80 deliveries.
- The log no longer holds full webhook addresses, only the name of the receiver. Addresses of chat services contain a secret.
- A [distributed finding](docs/security-updates/2026-12-28-v0.7.2-coverage.md#correlation) can link independent reports across addresses for the same identity and tenant within one engine. Reordering the same retained reports leaves the independent count unchanged. The result is advisory.
- `1sec config --validate` now rejects [API counts and IoT multipliers](docs/optional-checks.md#change-the-limits-of-a-check) that an enabled module would truncate or ignore. Fractional IoT multipliers remain valid. Runtime defaults are unchanged.
- `1sec config --validate` warns when a [dataset revision plan](docs/optional-checks.md#match-a-pre-approved-batch-of-unsigned-revisions) cannot advance with the configured source list. Invalid revision entries now identify the field and position without showing private values. Malformed dataset and retrieval source lists fail validation for the enabled module, even without a revision plan.
- New: `1sec alerts computers` shows the computers with the most serious alerts of the last seven days, next to `1sec alerts people`.
- New: `1sec ask "..."` turns a question into a search with the AI model that you connected. The model sees only the question. 1-SEC shows the filter, checks it and does the search itself.
- New: `GET /api/v1/openapi.json` describes the API of the engine for your tools.
- `1sec mcp` has the read-only tool `who_first`: people or computers with the most serious alerts.
- A named operator with a read permission can read the block list.
- A search for `login_failure` also finds events that were stored as `auth_failure`. The same goes for `login_success`, `http_request` and `http_response` and their other names.

### Fleet desk, saved reports and benchmarks

- [Fleet desk](docs/fleet-desk/README.md) opens locally from the source tree. Manage an expected roster, assign reviews to exact cross-engine event groups and see distributed advisories even without a group. Compare responses with separate observations. The desk cannot establish the source of either file or change an engine.
- [Compare two private reviews](docs/fleet-desk/README.md#compare-reviews) against one timeline. Inspect the original alert and confirm or undo individual decisions. Check for missing pages and follow a candidate alert from a response without losing your place.
- [AI sharing in Fleet desk](docs/fleet-desk/README.md#compare-ai-sharing) compares declared destinations per engine. Only fixed-label text previews are accepted. Plans omit the labels.
- In [Modules](docs/fleet-desk/README.md#compare-modules-across-your-roster), review all 16 built-ins across expected engines. Inspect input gaps and the sections supplied by a manually attributed module summary. Follow an exact module and engine to the timeline. Keep priorities and individual alert judgments in a private plan.
- [Recovery checks](docs/fleet-desk/README.md#check-service-after-rollback) distinguish a recorded rollback from a separate observation of service. Older plan and observation files remain readable.
- The [dashboard preview](docs/security-updates/2026-12-30-v0.7.2-fleet-desk.md) compares loaded reports by pattern or shared event ID. Live separates process polling from kernel notification counts and explains application outcomes. Source checks show changes in reported detail across modules. Live links to queued alert problems and incomplete remote polls. A history ID alone cannot establish which engine raised an alert. These changes require the companion website update.
- [The input reference](docs/module-status-meaning.md#which-events-count-as-samples) in `1sec modules info` now covers all 16 built-ins. It distinguishes regular samples, truncated text and the local correlation condition. The terminal detail view names the inputs behind each counter.
- [The terminal Modules view](docs/module-status-meaning.md#find-a-module-in-the-terminal) reserves a row for each of the 16 built-ins. Use `--filter` with an exact module ID for selected input gaps and available checks. The view keeps all 16 visible on long replies and counts expected firmware, builds or datasets that still need a check.
- [Handler activity](docs/module-status-meaning.md#read-handler-activity) in `1sec status` and the full terminal dashboard distinguishes failed, stuck, stopped and quiet modules. The blocking label accounts for disabled and dry-run settings even when an earlier count is positive.
- [Remote polls and alert notifications](docs/module-status-meaning.md#read-remote-polls-and-alert-notifications) show which kinds of sources are behind, whether alerts are waiting and how many deliveries need attention. A receiver’s HTTP acknowledgement does not establish that it acted.
- [Application outcomes](docs/module-status-meaning.md#read-application-outcomes) in `1sec modules evidence` reconcile the five results against flagged requests for API Fortress, Injection Shield and LLM Firewall. Require individual fields or check for lost evidence between replies.
- [`1sec modules evidence --require`](docs/module-status-meaning.md#require-saved-module-evidence) checks a saved reply or the candidate in a pair before writing a report. It can require all 16 enabled flags, specific modules, mapped sections or numeric fields. The reader skips decoding absent values.
- Saved inventory [version checks](docs/exposure-inventory.md#check-an-expected-rollout) now reject invalid time offsets and precision beyond nanoseconds before writing results. Errors identify the plan, page or row to correct.
- [`1sec modules evidence --require all-sections`](docs/module-status-meaning.md#require-saved-module-evidence) checks all 18 mapped sections, including ones absent from both replies. Add `--require all-enabled` to require all 16 enabled flags.
- [`1sec modules evidence --compare --require keep-baseline`](docs/module-status-meaning.md#keep-baseline-coverage) checks for missing evidence by name. A new section cannot mask the loss of a different one. The baseline needs at least one enabled built-in.
- [`1sec modules evidence --compare --gap-counts`](docs/module-status-meaning.md#compare-runtime-watcher-gap-counts) shows both saved values for five Runtime Watcher gap indicators. Missing values stay unknown. The default comparison and changed module count are unchanged.
- The synthetic benchmark checks the required dataset warning on each expected input. The offline reader can [verify warning types](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#verify-the-dataset-warning-type) in saved runs with `--verify-warnings`. Ambiguous totals stop the optional check before output.
- The offline benchmark reader can [require the planned outcomes](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#require-the-planned-outcomes) with `--verify-outcomes`. Two runs with the same unexpected flags now fail this optional check. When runs disagree, `--compare` separates added and removed flags for quiet, expected-warning and unscored cases.
- The offline benchmark reader rejects pairs that contain the same measurements in a different order. [`--verify-rounds`](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-for-repeated-measurements) also identifies exact ties within each module and profile, including ties across files.
- [`1sec exposure versions --check --per-asset`](docs/exposure-inventory.md#check-a-staged-rollout) lets teams specify a different expected version for each asset in a single saved inventory check. Rollout checks now count matching observations as they arrive and write results only after all pages validate.
- [Required platforms](docs/exposure-inventory.md#require-platform-coverage) let a staged rollout flag missing architectures or release trains even when every saved version matches. The optional `required_platforms` list applies per asset.
- A saved rollout plan can now [require observations from the rollout](docs/exposure-inventory.md#require-observations-from-the-rollout). Use `observed_since` for a shared start or a separate start per asset. A recent record that predates the required start can no longer confirm that plan.
- [`1sec exposure versions --check`](docs/exposure-inventory.md#check-an-expected-rollout) compares a roster against dated component pages. Missing, stale, mixed or incomplete evidence returns exit code 2 so scripts can distinguish it from input and output errors. Add `--exceptions` to show only unresolved assets while preserving the full roster totals and exit code.
- [`1sec exposure versions`](docs/exposure-inventory.md#look-up-a-package-in-saved-inventory) finds a package across saved inventory pages. Compare an exact version within one scope, with stale records and unknown versions shown separately. Works offline with text or JSON output.
- The [terminal dashboard](docs/module-status-meaning.md#read-file-reader-counts) wraps long file reader counts and keeps impaired readers and unconfirmed lines visible together on short screens when the row fits.
- [Saved comparisons](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-outcomes-in-both-runs) now show which modules had the same unexpected flags or missed warnings in both runs. HTML, print and text list flags on unscored cases separately.
- [Saved benchmark reports](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#read-the-warning-count) now identify which modules have cases expected to warn and which have no flag expectation. The HTML summary can show modules with warning cases even when every expected warning was recorded.
- [Saved benchmark comparisons](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#find-higher-ranges) can now isolate higher ranges for one metric. The text report also names profiles with a higher range and no lower metric.
- [Offline input coverage](docs/module-status-meaning.md#filter-module-rows-across-engines) now counts matching rows and engines beside the filters. **First match** jumps to the first matching engine and **Clear filters** restores every row.
- [Saved module comparisons](docs/module-status-meaning.md#find-gaps-in-both-replies) now list sections unreadable in both replies, including unchanged gaps. HTML, text and JSON separate those gaps from losses and gains.
- [Terminal status notices](docs/module-status-meaning.md#read-dashboard-status-notices) now show how many additional notices a short screen hides. Plain snapshots wrap the full list. Failed reads keep their recovery guidance at 33 columns and flag future last-read times as unknown.
- The [terminal event summary](docs/module-status-meaning.md#read-the-terminal-event-counts) wraps long counts and preserves the full inventory shortcut on narrow screens.
- [Terminal alert counts](docs/module-status-meaning.md#read-the-terminal-alert-counts) preserve each reported severity when the other is missing. Compact views distinguish an empty page from an unavailable one. Short screens name open critical or high alerts when the totals do not fit.
- [Saved Runtime Watcher comparisons](docs/module-status-meaning.md#compare-saved-runtime-watcher-states) flag changes in reported states and field availability even when both replies supply the same sections. Numeric changes alone leave the row unchanged.
- [Compare two saved module replies](docs/module-status-meaning.md#compare-two-saved-module-replies) with `1sec modules evidence --compare`. Text, JSON and offline HTML show changed module states, lost or gained sections and changes in gap reasons across all 16 built-ins.
- Saved HTML reports keep keyboard focus visible when a filter wraps. In high-contrast mode, the input map, module bars and benchmark charts use shapes that follow the system palette.
- The [Rust status line](docs/sidecar-bundles.md#read-the-rust-status-line) stays visible in compact terminal overviews. The Rust table distinguishes missing flags from false values and identifies conflicting replies.
- The [terminal dashboard](docs/module-status-meaning.md#read-the-terminal-module-counts) shows how many of the 16 built-ins supplied samples and how many are absent from the reply. The full snapshot names missing built-ins.
- [Rejected benchmark comparisons](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#understand-a-rejected-comparison) now name every affected module and separate flag changes from notice-only changes. The reader still withholds the report.
- Saved benchmark summaries mark percentiles that hit the timer limit in any round. [Inspect individual timing rounds](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#inspect-individual-timing-rounds) with `--format rounds-csv`. The original summary CSV keeps its 22 columns.
- [Review a saved benchmark in HTML](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#review-one-saved-run-in-html) with optional outcome confirmation. Filter exceptions and unscored cases, then jump to each module’s timings. Printing includes all 16 modules.
- [Compare two saved benchmark runs in HTML](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#review-an-offline-html-comparison). The report works offline, highlights mixed and clock-limited profiles, and prints all 160 metric rows even when a filter is active.
- The [saved benchmark comparison](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#read-mixed-benchmark-results) shows profiles with both lower and higher measurements. Small timing changes retain their sign. The reader rejects copies of the same measurements even if the files have different formatting or timestamps.
- [Saved module reports](docs/module-status-meaning.md#read-section-gaps) identify partial replies and list missing, null, empty and invalid sections. Filter the HTML report to modules with gaps or print all 16 rows. JSON keeps the existing status field and adds section counts and gap reasons.
- The [terminal inventory](docs/exposure-inventory.md#read-the-terminal-labels) now distinguishes missing device counts from zero and separates unknown fixes, workarounds and missing versions. Both views show stale or disputed evidence before the version. Narrow windows keep the first line of indented text visible.
- [Review gap reasons](docs/module-status-meaning.md#understand-gap-reasons) for each sampled module. Detailed HTML includes a **Gaps only** filter, the JSON report adds `gap_counts`, and narrow terminals keep gap totals and unknown ages visible.
- The [saved benchmark reader](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#saved-report-reader-cost) decodes each test event once. It rejects malformed event fields and reported build failures. Median time per saved report fell from 9.83 ms to 8.12 ms on one Windows workstation.
- [Compare two saved benchmark runs](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#compare-two-saved-benchmark-runs) across 16 modules. The standalone reader checks outcomes before comparing timing and allocation ranges. Empty or conflicting comparison options now fail before export.
- [Read a saved modules reply](docs/module-status-meaning.md#read-a-saved-modules-reply) offline with `1sec modules evidence`. Text, JSON and HTML distinguish overall process monitor state, polling counters and Linux kernel notifications. Reports list all 16 built-ins and omit free-text reasons, unknown names and timestamps.
- `1sec status --inputs-stdin` and the saved benchmark reader now save named reports only to new files. Use a fresh filename for each export. Existing files survive interrupted writes and competing saves. [Saving offline reports](docs/module-status-meaning.md#review-a-saved-snapshot-or-a-group-offline) explains the hard-link requirement and stdout options.
- [Export counts without engine labels](docs/module-status-meaning.md#export-counts-without-engine-labels) with `1sec status --inputs-stdin --by-module`. Text, HTML, JSON and CSV show one row per built-in module. Missing measurements stay distinct from measured zeroes. Detailed CSV now writes one row at a time. See [offline export measurements](docs/security-updates/2026-12-29-v0.7.2-input-reports.md#offline-export-measurements) for timing and allocation results.
- [Compare two saved periods](docs/module-status-meaning.md#compare-two-saved-periods) in `1sec status --inputs-stdin`. See newly missing reports and changes in module receipt timing. The offline HTML reports include a 16-module map, a changes filter and a linked alert timeline. Expand **Compare by module** to see the engines behind each count. Reports embed the black 1-SEC wordmark and official browser icon. Keyboard focus uses an underline and a subtle tint. Printed tables keep the selected filters and repeat the engine name and snapshot time on continuation pages. JSON distinguishes unavailable comparisons from zero changes.
- [Offline benchmarks](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-which-inputs-actually-counted) now attribute alerts to input IDs, check individual receipts outside the timer and count shared cases once. Unplanned dataset warnings remain separate from unexpected flags. A [standalone results reader](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-a-saved-benchmark-run) checks saved runs before exporting a table, CSV or JSON.
- [Compare saved review decisions](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md#compare-alerts-with-saved-reviews) with alerts by scope and module. The offline timeline separates conflicting records and shared-key decisions. Reviewer names and notes stay out of the report. [Review gaps](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md#why-review-evidence-is-missing) now explain missing evidence per scope, module and alert in text, JSON and HTML.
- Follow [shared event references and local alerts](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md) across saved pages with `1sec correlator timeline`. Export a private HTML report or JSON. The CLI and full dashboard also show advisory counts and pending queue entries when available.
- Review [selected-input timing](docs/module-status-meaning.md#review-input-timing) in the terminal or compare up to 32 saved snapshots offline. Check an expected roster for missing machines and old snapshots. Optional per-module limits distinguish late receipts from missing measurements. The local HTML report needs no server.

## v0.7.1

- Interactive update checks can install the selected release on eligible standalone copies. If the replacement fails its version check, the updater attempts to restore the previous program. Operators restart services separately.
- Removal starts with a preview. Managed Linux installations and manual archives have separate procedures. Both keep settings, profiles, logs and alert history.
- Notification reminders respect per-device history. The terminal keeps inventory findings in view on small screens. Search with `1sec help find:cve` or `1sec help find:exposure`.

[Release notes and upgrade checks](docs/security-updates/2026-12-27-v0.7.1.md) · [Published downloads](https://github.com/simpleending/1-sec/releases/tag/v0.7.1)

## v0.7.0

- Terminal views handle narrow screens and empty states. The feature finder helps locate modules and commands.
- Fleet preserves host numbers within a snapshot when filtering. Missing counts, future check-ins and different builds have distinct labels.

[Release notes and package choices](docs/security-updates/2026-12-26-v0.7.0.md) · [Published downloads](https://github.com/simpleending/1-sec/releases/tag/v0.7.0)

## v0.6.9

- A flood of attacks can no longer push rare alerts out of the list, also after a restart. `1sec alerts` groups repeats.
- On Linux, a block also covers containers, and a disabled user cannot sign in with an SSH key.
- Slack, Discord and Teams get readable messages. The dashboards show every part of the engine and whether it can block.
- The Docker Compose file and Kubernetes upgrades work again, and the installer can replace its own copy.

[Release notes, upgrade checks and limits](docs/security-updates/2026-12-25-v0.6.9.md).

## v0.6.8

- Plain `1sec up` now protects without setup. It watches programs and sign-ins and, with administrator rights, blocks an internet address that guesses passwords. `1sec up --watch-only` only warns.
- `1sec agent` gives an AI assistant safe instructions, and `1sec enforce undo ADDRESS` removes a block.
- Alerts and events survive a restart or a crash, and many checks report fewer false alarms and more attacks.

Reader status distinguishes quiet inputs from missing evidence. Disputed observations and advisories are handled conservatively, explanations cite current sources, and partial module startups roll back. [Release notes, upgrade checks and limits](docs/security-updates/2026-12-23-v0.6.8.md).

## v0.6.7

- The free terminal dashboard now shows enrolled inventory, vendor evidence and explicit, role-bound review controls. Missing, incomplete or stale evidence is not a clean bill of health.
- The embedded local browser at `/ui/` is retired. The free CLI and paid hosted fleet dashboard are the two official dashboards; custom local clients retain the authenticated engine APIs.
- Optional AI explanations use only six public advisory facts, require an explicitly accepted configured destination, and do not modify findings or systems.

[Release notes and upgrade checks](docs/security-updates/2026-12-23-v0.6.7.md) · [Dashboard migration](docs/dashboard-migration.md)

**Packaging:** the [v0.6.6 source tag](https://github.com/simpleending/1-sec/tree/v0.6.6) did not produce release archives. v0.6.7 preserves that tag and corrects a package documentation comment; no inventory runtime behavior changed between those two source versions.

## Earlier releases

[0.6.5 release notes](docs/security-updates/2026-12-22-v0.6.5.md) · [Published releases](https://github.com/simpleending/1-sec/releases)
