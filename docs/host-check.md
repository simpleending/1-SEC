# Host check and compliance view

Read-only commands. None of them changes a setting on the computer.

## Check the security settings of this computer

```bash
1sec check --host          # table, then what to change
1sec check --host --json
```

This reads common settings on Linux, macOS and Windows: about 25 to 40 per system, such as remote sign-in, the firewall, automatic updates, administrator rights, disk encryption and logging. The list is our own selection from common hardening guidance. It is not a benchmark, and passing it does not mean the computer is secure.

Each result is one of three:

- **pass**: the setting was read and is as expected.
- **fail**: the setting was read and is not. The line under "What to change" says what to do.
- **unknown**: it could not be read, for example because administrator rights are missing, the program is not installed, or the check does not apply. Unknown never counts as a pass.

The exit code is 1 when at least one check failed. Unknown results alone do not fail the command.

Run it as root or administrator to read more. Without that, checks such as the effective SSH settings, password files and disk encryption can be unknown.

Limits:

- It reads the local computer only, never another computer or a container from outside.
- An active ufw or firewalld passes. Its rules can still be too open, and they are not judged.
- Your own nftables or iptables rules pass when they drop what no rule allowed: by the policy, or by a last rule for everything or for new connections. Closing single ports, senders or broken packets is a fail. A rule for one network card or one protocol is unknown, and so is a closed firewall that lets in everything from one network card or of one protocol.
- IPv4 and IPv6 are judged apart. When the computer has a public IPv6 address, rules for IPv4 alone are a fail.
- Settings applied by management tools can live in places that are not read.
- When `sshd -T` cannot run, the SSH configuration files are read. `Match` blocks are not evaluated.
- The two checks of SSH algorithms need `sshd -T` or complete lists in the files. An OpenSSH that has no key exchange against quantum computers is unknown, not a fail: it needs an update, not a setting. For TLS, certificates and other servers see [Check your servers, certificates and keys](optional-checks.md#check-your-servers-certificates-and-keys).
- Programs are run from fixed system folders, with a time limit of 10 seconds and no shell.

## Repeat it while the engine runs

This is off by default.

```yaml
host_check:
  enabled: true
  interval_hours: 24   # 1 to 720; 0 means 24
```

The engine runs the checks when it starts and then on this schedule. It raises one medium alert when a check that passed before fails now. The alert only reports: it starts no response. A check that never passed raises nothing, so run `1sec check --host` once to see the current state.

The last definite result of each check is kept in `host-check.json` in the data folder, so a restart does not hide a change. An unknown result keeps the earlier one. `GET /api/v1/status` shows the time and counts of the last run under `host_check`.

The engine reads with its own rights. If it does not run as root or administrator, more checks are unknown. A change to these settings needs a restart.

## Review the accounts

```bash
1sec check --accounts                          # table
1sec check --accounts --format csv > review.csv
1sec check --accounts --staff staff.csv --json
```

This lists the accounts of this computer. It also reads the Keycloak, Okta, Entra ID and AWS sources under `collectors` in your config file, with the same secrets in the environment. It changes nothing.

For each account it shows the questions that somebody should answer:

| Question | When |
|---|---|
| `administrator` | The account can change other accounts or the whole system |
| `unused_90_days` | The last use was more than 90 days ago |
| `never_used` | The source says never, and the account or its password is older than 30 days |
| `no_second_factor` | The source says that there is none |
| `password_older_than_a_year`, `key_older_than_a_year` | The date is known and that old |
| `administrator_password_never_expires` | Only for administrators |
| `no_owner_in_staff_list` | Only with `--staff` |

An account that is switched off gets no question. What a source does not tell is `unknown`, and unknown raises no question.

The staff list is a CSV file with titles. The column `person` is the owner. Each other cell of a line is an account name or address of that person.

| Source | What it tells | What it does not |
|---|---|---|
| Linux | Names, administrators (groups and sudo rules), password dates, last sign-in from `lastlog` or `lastlog2` | Second factor, age of SSH keys, accounts of a directory service. Sudo rules with an alias for people, a net group or a name in quotes are not worked out: the output says so, and accounts that nothing else names are then `unknown`. An account with a locked password can still have a key, so it is `unknown` and not off. Run as root |
| Windows | Local accounts, administrators, password age, last sign-in on this computer | Second factor, accounts of a domain or of Entra ID |
| macOS | Names and administrators | Everything else |
| Keycloak | Second factor, password date, administrators, last sign-in while the events are kept | An older sign-in |
| Okta | Last sign-in, password date, administrators, second factor | Needs a token that may read users and administrator roles |
| Entra ID | Last successful sign-in, password date, second factor, administrators (also through groups), age of the secrets of your apps, and which of them run out soon | See below |
| AWS | The credential report: passwords, keys, second factor, last use | Which users are administrators, except root. Needs `iam:GenerateCredentialReport` and `iam:GetCredentialReport` besides `sts:GetCallerIdentity` |

At most 20,000 accounts of a source are listed, and Keycloak and Okta are asked for details of the first 1,000. The output says so when a list is cut. Okta, Entra ID and AWS were tested with their documented answers only, not with a real account.

**Entra ID** uses the app of the source `entra`, see [Microsoft Entra ID](identity.md#microsoft-entra-id). Each fact needs its own **application** permission, and all of them only read. Without one, the output names it and the fact is `unknown`.

| Fact | Permission |
|---|---|
| Users, password dates | `User.Read.All` |
| Last sign-in, second factor | `AuditLog.Read.All`, and a P1 or P2 licence |
| Administrators | `RoleManagement.Read.Directory`, and `GroupMember.ReadBasic.All` for groups |
| Secrets of apps | `Application.Read.All` |

- Microsoft notes successful sign-ins only since December 2023. For an older account without one, 1-SEC uses the last try, or says `unknown`.
- A guest has the password and often the second factor in another organization, so both are `unknown`.
- A role that a person may switch on for some hours counts only while it is on.
- Rights that an app has without a role are not judged.

The exit code is 1 when a source could not be read. Questions alone do not fail the command.

## Check database and web servers

```bash
1sec check services                      # this computer; run as root to read all files
1sec check services --root ./image       # an unpacked image or a mounted disk
1sec check services --format html > services.html
```

This reads the settings files of PostgreSQL, MySQL and MariaDB, Redis and Valkey, MongoDB, nginx and Apache, with all files that they include. It changes nothing, starts no program and opens no connection.

| Server | What is checked |
|---|---|
| PostgreSQL | Rules that let somebody in without a password, passwords sent openly or kept as MD5, rules for every address, TLS for other computers, sign-ins in the log |
| MySQL, MariaDB | Sign-in switched off, TLS for other computers, statements that can read or write any file |
| Redis, Valkey | No password, a port without TLS for other computers, debug and module commands |
| MongoDB | No sign-in, TLS for other computers |
| nginx | TLS before 1.2, folders that list their files, an `alias` that opens the folder above it, a decoded address in headers and redirects, system folders given out |
| Apache | TLS before 1.2, folders that list their files, a disk that is open by default, status pages for everybody, TRACE |

Results are **pass**, **fail** or **unknown**, as above, and the exit code is 1 when a check failed. If a file could not be read, nothing passes that could stand in it.

- The files are looked for in the usual places of Linux packages, the official images and Homebrew. Another place is not found. A server on Windows is not looked at.
- Options of the start command and of a cloud service are not seen. A container often gets its password this way, so look at its command too.
- A database without a password on this computer alone is a fail as well: every program here can use it, and so can a web application that an attacker makes send requests.
- When no setting names the versions of TLS, the result is unknown, because the version of the server and the system decide. [`1sec check tls`](optional-checks.md#check-your-servers-certificates-and-keys) asks the running server.
- Some defaults depend on the program. PostgreSQL before 14 keeps new passwords as MD5, and MariaDB lets statements read and write files where MySQL does not. 1-SEC tells them apart by `PG_VERSION` in the data folder and by the installed program. When it finds neither, the result is unknown.
- The accounts of MySQL and MariaDB are kept in the database and not in a file, so an account without a password is not seen. A new MariaDB of Red Hat or Rocky Linux has such accounts: run `mariadb-secure-installation`.
- MySQL 8 has a second port, 33060. `bind_address` does not count for it, so set `mysqlx_bind_address` too. What `SET PERSIST` and `ALTER SYSTEM` wrote is read as well.
- In Apache, parts that depend on a module or a name count as active.
- With `--root`, links are followed inside that folder only.

## Check an Active Directory

```bash
1sec check directory dc1.corp.example --user 'CORP\reader'   # asks for the password
1sec check directory ldap://dc1.corp.example --user reader@corp.example --json
1sec check directory --ldif export.ldf --format html > directory.html
```

This reads the accounts, groups and the domain entry of one Active Directory domain, and looks for settings that attackers use. It only searches and changes nothing.

| Check | Fails when |
|---|---|
| `anonymous_read` | The server shows a person to somebody who did not sign in |
| `kerberos_preauthentication` | An enabled account does not need pre-authentication, so everybody can ask for data to guess its password |
| `service_password_age` | A person-like account with a service name has a password older than a year. Managed service accounts are left out |
| `unconstrained_delegation` | An account or computer other than a domain controller can act as anybody who signs in to it |
| `admin_password_expires` | The password of an administrator never expires |
| `admin_password_age` | The password of an administrator is older than a year |
| `unused_administrators` | An administrator did not sign in for 90 days, or never in 30 days since the account exists |
| `krbtgt_password_age` | The password of `krbtgt` is older than 180 days |
| `machine_account_quota` | Every user can add computers to the domain |
| `directory_replication` | Somebody besides domain controllers and administrators can copy the passwords of the domain |

Results are **pass**, **fail** or **unknown**, as above. What was not read is unknown. The exit code is 1 when a check failed.

- **The connection is always encrypted.** The command uses LDAPS on port 636, or StartTLS on port 389 with `--starttls` or an address with `ldap://`. The certificate must be valid for the name that you give, so an IP address often does not work. For your own certificate authority use `--ca-file`. There is no option to skip this.
- **The password** comes from the variable `ONESEC_LDAP_PASSWORD`, or the command asks for it. It is never an option, because other users of a computer can see the options of a program.
- **The account** can be an ordinary one. It can read all of this in a domain with the usual rights. Do not use an administrator.
- Administrators are members of Administrators, Domain, Enterprise and Schema Admins, and of Account, Server, Print and Backup Operators, also through other groups. Rights that somebody gave to other groups or on single objects are not followed.
- Windows writes the last sign-in with a delay of up to 14 days. `unused_administrators` does not allow for it, so look at the date before you disable an administrator.
- One domain is read, not the whole forest. Keys of read-only domain controllers, trusts, certificates services and group policies are not looked at.
- A denied right is not taken into account in `directory_replication`. A server that syncs the directory with a cloud often needs this right, so the check names it. Protect that server like a domain controller.
- Another LDAP directory than Active Directory or Samba gets only the first check. The rest is unknown.
- At most 500,000 accounts and 100,000 groups are read. Beyond that, a check can fail but not pass.

### Look at ordinary accounts too

```bash
1sec check directory dc1.corp.example --user 'CORP\reader' --ordinary
```

`--ordinary` adds two checks of enabled accounts that are no administrators. They are off by default, because most domains have many such accounts.

| Check | Fails when |
|---|---|
| `unused_accounts` | Nobody used the account for 90 days, or never in 30 days since it exists. Service accounts count too, computers do not |
| `people_password_expires` | A password has the mark "Password never expires", or the password policy of the domain sets no maximum age. Accounts with a service name are left out, because `service_password_age` looks at them |

- **The last sign-in can be up to 14 days late.** An account is named only when its date is more than 104 days old. Accounts with a date between 90 and 104 days are counted, not named, and the check is then `unknown` if it found nothing else. If your domain sets another delay (`msDS-LogonTimeSyncInterval`), that one is used. With a delay of 0 the date is not written at all, and the check is `unknown`.
- Disable an unused account first and delete it some weeks later. Some accounts are needed once a year.
- A password that never expires is no fault by itself when everybody has a second factor and you look for leaked passwords.
- Password policies for single groups (fine-grained policies) are not read, because an ordinary account may not see them.

Tested against a real Samba domain controller, not against a large Windows domain.

### From an export

With `--ldif`, no server is asked. The file can come from `ldifde` on Windows or from `ldapsearch`:

```bash
ldapsearch -LLL -H ldaps://dc1.corp.example -D reader@corp.example -W -E pr=500/noprompt -E '!1.2.840.113556.1.4.801=::MAMCAQQ=' \
  -b DC=corp,DC=example '(|(objectClass=domainDNS)(objectClass=group)(objectClass=user))' \
  objectClass sAMAccountName userAccountControl objectSid pwdLastSet lastLogonTimestamp whenCreated primaryGroupID memberOf \
  servicePrincipalName groupType ms-DS-MachineAccountQuota msDS-LogonTimeSyncInterval maxPwdAge nTSecurityDescriptor > export.ldf
```

```bat
ldifde -s dc1.corp.example -d DC=corp,DC=example -r "(|(objectClass=domainDNS)(objectClass=group)(objectClass=user))" -l "objectClass,sAMAccountName,userAccountControl,objectSid,pwdLastSet,lastLogonTimestamp,whenCreated,primaryGroupID,memberOf,servicePrincipalName,groupType,ms-DS-MachineAccountQuota,msDS-LogonTimeSyncInterval,maxPwdAge,nTSecurityDescriptor" -f export.ldf
```

An export without `maxPwdAge` or `msDS-LogonTimeSyncInterval` still works: `people_password_expires` cannot pass then, and the delay counts as 14 days.

In the first command, the option with the long number asks for the access list without the part that only administrators may read. `ldifde` has no such option: if the file holds no access list, `directory_replication` is unknown. `anonymous_read` stays unknown with a file. Files up to 1 GB are read, and a file or address that the export points to is not opened. The export lists your accounts, so keep it safe and delete it afterwards.

## List the AI assistants and MCP servers

```bash
1sec check --ai-tools                    # settings of the current user
1sec check --ai-tools --project ./repo   # also the settings in this folder
1sec check --ai-tools --json
sudo 1sec check --ai-tools --all-users   # also other users; needs root or administrator
```

This reads the known settings files of Claude Code, Claude Desktop, Codex, Cursor, VS Code, GitHub Copilot CLI, Gemini CLI and Windsurf (Devin Desktop) on Linux, macOS and Windows. It lists the assistants, their MCP servers and hooks, and settings worth a look:

| Severity | Examples |
|---|---|
| high | The assistant runs every command without a question. A server starts by fetching a program and running it. |
| medium | A key in plain text. An allow list that covers every command. A server address without TLS. A program in a temporary or download folder. Hooks that a project folder brings. A settings file that every user can change. A skill whose text turns the assistant against its user, for example with an order to keep something from you. |
| low | A package without an exact version. A start command that goes through a shell. Hooks switched off. |

It also lists installed skills, extensions and plug-ins by name:

| Assistant | Where |
|---|---|
| Claude Code | Skills in `~/.claude/skills`, and `/etc/claude-code/.claude/skills` on Linux. Plug-ins that `enabledPlugins` in its settings switches on |
| Codex, Cursor, Gemini CLI | Skills in the shared folder `~/.agents/skills`. Codex also in `/etc/codex/skills`, Cursor in `~/.cursor/skills`, Gemini CLI in `~/.gemini/skills` |
| GitHub Copilot CLI | Skills in `~/.copilot/skills` |
| Gemini CLI | Extensions in `~/.gemini/extensions` |

With `--project`, the skill folders of the project are listed too. The list shows that something is installed. Only the text of a skill (`SKILL.md`, up to 256 KB) is read, for orders that no ordinary skill needs: keep something from the user, drop the task, carry data away. Scripts beside it are not read, and an order in other words is missed. Extensions of VS Code, Claude Desktop and Cursor and plug-ins of other assistants are not listed.

It starts no server, opens no connection and changes nothing. Keys, tokens and values of variables are not shown, only their names. Known forms of keys are also taken out of addresses and arguments. The exit code is 1 when there is a high finding.

Limits:

- It knows the standard paths and forms that the makers describe in January 2027, and moved folders such as `CLAUDE_CONFIG_DIR` of the current user. Another assistant, a server or hook inside a plug-in, a setting kept on the maker's server or a path given on the command line is not seen.
- A file that cannot be read is listed as not read. It never counts as clean. With `--all-users` and `--project`, this includes a file behind a link that leads out of that home or project folder.
- The name of a server says nothing about what it does. To limit and record calls, use the [MCP gateway](ai-agents.md).

### Repeat it while the engine runs

This is off by default.

```yaml
modules:
  ai_containment:
    settings:
      assistant_check:
        interval_hours: 6   # 1 to 720
```

The engine looks when it starts and then on this schedule. The first run only learns what is there, so run `1sec check --ai-tools` once to see the current state. Later runs raise one alert for each of these:

| Alert | When | Severity |
|---|---|---|
| `assistant_mcp_server_changed` | A new MCP server, or one with another program, argument, address or variable | Low. Medium or High when the check finds something wrong with it, and Medium when it is missing in `allowed_mcp_servers` |
| `assistant_new_hook` | A new or changed hook command | Medium. High when it fetches a program and runs it |
| `assistant_setting_risky` | A setting from the table above that was not there before | As in the table above |

- Most of these changes are made by the user or by an installed program. The alert asks whether somebody knows about it. It starts no response and changes nothing.
- A change that is undone before the next run is not seen. A new key alone is no change. A file that cannot be read says nothing, and is compared again when it can.
- One run raises at most 20 alerts. The last one says how many more changes there are.
- The engine reads with its own rights. As root or administrator, which is usual for the Windows service, it reads the settings of every user. Otherwise it reads only those of its own account and those for the whole computer. **The Linux service of the packages has an account of its own and cannot look into home folders, so it sees only the settings in `/etc`.** To watch your own assistants on Linux, run the engine as your user.
- Project folders are not searched. New skills and plug-ins raise no alert by themselves, only a skill with such orders in its text (`assistant_setting_risky`).
- `GET /api/v1/modules` shows the time, the counts and problems of the last run under `assistant_check`, with `all_users: false` when other users were not read. The names of what was seen stay in `assistant-check.json` in the data folder, without keys and commands. A change to these settings needs a restart.

## See supporting evidence for a framework

```bash
1sec compliance --framework pci        # or hipaa, soc2, nist, iso27001
1sec compliance --framework nist --days 7 --json
1sec compliance --framework soc2 --result files.json --result github.json
```

For each requirement that 1-SEC can tell something about, this shows the related modules, whether they run and have received data, the related host check results, the number of alerts in the period, and what the checks of settings found:

- **AWS and clusters:** the last result of the running engine, when it has the sources [`aws_posture`](optional-checks.md#read-aws-account-settings) or [`cluster_posture`](deployment-check.md#let-the-engine-repeat-it).
- **Files, GitHub and clusters without the engine:** results that you saved, for example with `1sec check --github owner/name --json --output github.json`.

Each result stands with its date and the names of the checks that failed. Without any result the report says "no check was made (unknown)". A pass does not count when the result is older than the period (`--days`), has no date, or is not complete, or when the last look of the engine did not work. It is then unknown. What you accepted or skipped is counted apart, and is no pass.

**This is supporting evidence, not proof of compliance.** An assessor decides what meets a requirement. Only a part of each framework is listed. The report names some gaps, and every requirement that is not listed is not covered.

Read it with these limits in mind:

- "receiving data" means the module handled at least one event since the engine started. It does not show that the right sources are connected. See [module status](module-status-meaning.md).
- "no data yet" means the module runs and has handled nothing. It gives no evidence.
- Alerts are counted from the alerts the engine still keeps, at most 30 days. An alert count is by module, so one alert can show under several requirements. No alerts does not mean no attacks.
- Host checks describe the computer that runs the command, at that moment. Run it on the computer you care about. Checks that do not exist on that system are left out.
- A requirement with host checks only shows an alert count when the scheduled host check raised one. That schedule is off by default.
- Without a running engine, module states and alert counts are unknown, not zero.
- The descriptions of the requirements are short and in our own words. Read the framework for the real text.

The mapping is in `internal/compliance/mapping.go`, with the public source of each set of identifiers, and `settings.go` says which settings belong together. The identifiers of the CIS benchmarks are not used.
