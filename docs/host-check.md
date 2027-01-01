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
| medium | A key in plain text. An allow list that covers every command. A server address without TLS. A program in a temporary or download folder. Hooks that a project folder brings. A settings file that every user can change. |
| low | A package without an exact version. A start command that goes through a shell. Hooks switched off. |

It starts no server, opens no connection and changes nothing. Keys, tokens and values of variables are not shown, only their names. Known forms of keys are also taken out of addresses and arguments. The exit code is 1 when there is a high finding.

Limits:

- It knows the standard paths and forms that the makers describe in January 2027, and moved folders such as `CLAUDE_CONFIG_DIR` of the current user. Another assistant, a plugin, a setting kept on the maker's server or a path given on the command line is not seen.
- A file that cannot be read is listed as not read. It never counts as clean. With `--all-users` and `--project`, this includes a file behind a link that leads out of that home or project folder.
- The name of a server says nothing about what it does. To limit and record calls, use the [MCP gateway](ai-agents.md).

## See supporting evidence for a framework

```bash
1sec compliance --framework pci        # or hipaa, soc2, nist, iso27001
1sec compliance --framework nist --days 7 --json
```

For each requirement that 1-SEC can tell something about, this shows the related modules, whether they run and have received data, the related host check results and the number of alerts in the period.

**This is supporting evidence, not proof of compliance.** An assessor decides what meets a requirement. Only a part of each framework is listed. The report names some gaps, and every requirement that is not listed is not covered.

Read it with these limits in mind:

- "receiving data" means the module handled at least one event since the engine started. It does not show that the right sources are connected. See [module status](module-status-meaning.md).
- "no data yet" means the module runs and has handled nothing. It gives no evidence.
- Alerts are counted from the alerts the engine still keeps, at most 30 days. An alert count is by module, so one alert can show under several requirements. No alerts does not mean no attacks.
- Host checks describe the computer that runs the command, at that moment. Run it on the computer you care about. Checks that do not exist on that system are left out.
- A requirement with host checks only shows an alert count when the scheduled host check raised one. That schedule is off by default.
- Without a running engine, module states and alert counts are unknown, not zero.
- The descriptions of the requirements are short and in our own words. Read the framework for the real text.

The mapping is in `internal/compliance/mapping.go`, with the public source of each set of identifiers.
