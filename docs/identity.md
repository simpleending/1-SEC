# Watch sign-ins and accounts

This page is about the accounts of people and programs: which changes 1-SEC reports, which sign-in services it can read, and how to let it act there. 1-SEC reads what the service wrote into its log. It is not the login page and does not ask for a second factor itself.

## When a second factor is removed

No setting is needed. The alert `mfa_removed` appears when a log says that a sign-in step such as an authenticator app, a passkey or a phone was removed or reset.

| What happened | Severity |
|---|---|
| Another person, for example the help desk, removed it | Medium |
| The person removed it and set up a new one within 10 minutes, from an address they use | none |
| The person removed it, and no new one followed | Low |
| The person removed it less than a day after a sign-in from a network they never used | High |
| After the removal, a network that the person never used signs in within a day | High, or Medium when the country is one they use |
| One account removes the factors of 3 or more people within an hour | High |
| The log does not name who did it, or the account was closed just before | Low |

For an administrator the severity is one step higher. 1-SEC learns who is an administrator from role changes that it sees. Name the others:

```yaml
modules:
  identity_monitor:
    settings:
      admin_accounts: ["root@example.com", "breakglass"]   # names or IDs
```

A network counts as new only after five sign-ins of that person. This memory starts again after a restart, unless you turn on the [sign-in history](#sign-ins-from-a-new-country-or-device). These alerts never block an address, because it is often the one of an administrator.

## Sign-ins from a new country or device

```yaml
modules:
  auth_fortress:
    settings:
      sign_in_history:
        enabled: true
        state_file: ./data/sign-in-history.json
        # ip_country_file: /etc/1sec/ip-country.csv
        # trusted_ranges: [198.51.100.0/24]   # exits of your own VPN
        # max_people: 20000
```

It is off by default. The module learns the networks, countries and devices that each person uses. It starts to judge after 14 days and five sign-ins. A device is the browser family and the system, without the version.

Travel, a VPN and a new phone are common, so one new thing alone says little:

| What is new | Alert `new_sign_in_place` |
|---|---|
| Only the network, or only the device | None. The status counts it |
| The country | Low |
| The network and the device, and another sign | Medium |
| The country, and another sign | Medium |
| The country and the device | Medium |
| The country and the device, and another sign | High |

Another sign is one of these: three wrong passwords from the same address today, a password that somebody else set within a day, an address that the sign-in service knows from attacks, or a sign-in that it calls risky.

Each person gets one such alert a day, and another one only if it is more severe: a trip in the morning does not hide an attack in the evening. If another alert of the same or a higher severity already tells about the same sign-in, this one stays quiet. If many people come from one new network on one day, only the first, the tenth and the hundredth give a Low alert.

- Okta gives the country. Keycloak and sign-in logs of a server do not, and they do not name the browser either, so no device is new there. For the country, add a country list as a CSV file with `first address,last address,country code` in each line. The free "IP to Country Lite" list of DB-IP has this form. 1-SEC does not ship it, load it or update it. Read its licence first. The network module uses the same file for [its country list](network-logs.md#visitors-from-countries-that-you-do-not-expect).
- An attacker with the same browser and system, in the same country, looks like the person. This check does not find them.
- It does not matter how the name was typed: `ana`, `ANA` and `ana@corp.example` are one person if the service gives one ID for them. Without an ID, upper and lower case are ignored, and a short name and a mail address stay two persons. Accounts of a Linux computer are the exception: there, `Ana` and `ana` are two persons. All checks of sign-ins work this way, also with this setting off.
- A state file of an earlier version is still read. A person whose name was typed in several ways then starts with the record of one of them.
- The state file holds a hash in place of each name and ID, parts of addresses (the first three numbers), countries and browsers. Only its owner can read it. Delete it to forget everything.
- After a restart, the other sign-in checks also know the usual networks again.
- After a pause, the readers of the sign-in services and of the Windows log bring older events at once. The sign-in checks judge these by the time at which they happened, not by the time of reading.
- A change of these settings needs a restart.

## What service accounts usually do

1-SEC learns for a day which actions a service account does and from which addresses. After that, a new action gives the alert `unusual_svc_activity` and a new address `svc_unusual_ip`, both once a day. What goes on for a week counts as usual. This is always on for events of the types `service_account_activity` and `api_key_usage`.

Without more, this is forgotten when the engine restarts, and the first day begins again. To keep it:

```yaml
modules:
  identity_monitor:
    settings:
      service_account_memory:
        enabled: true
        state_file: ./data/service-accounts.json
        # max_accounts: 10000
        # keep_days: 90      # forget an account that nobody saw for so long
```

- The file is written every 10 minutes and at a normal stop. After a crash, the last minutes are missing.
- The file holds a hash in place of each account name. Actions and addresses stand in it as they are. Only its owner can read it.
- The file has a seal, and its key lies beside it in `service-accounts.json.key`. If something else changed, damaged or removed the file, 1-SEC does not believe it: it learns again and gives the High alert `service_account_memory_state`. A changed file stays as it is, so that you can look at it, and nothing is saved until you move both files away and restart. Somebody with administrator rights who knows 1-SEC can still make a right seal.
- To forget everything yourself, stop the engine and delete both files.
- If all places are taken, new accounts are not watched and the status counts their events as `Refused`. An account that is known never loses its place to a new one. Places become free when accounts are not seen for `keep_days`, or for a week when the list is full.
- The time in which the engine did not run does not count as part of the first day.
- A change of these settings needs a restart.

## Who to look at first

```bash
1sec alerts people          # or GET /api/v1/people
1sec alerts people --json
```

This adds up the open alerts of the last 7 days for each person, as a score from 0 to 100, with the reasons. It is always on, reads no new source and starts no action.

- An alert gives 60 points (critical), 40 (high), 20 (medium) or 5 (low). The strongest one counts fully, the next one half, the next one a quarter, and so on.
- Points fall to a half after 3.5 days. Each rule counts once a day for a person, so one noisy rule cannot fill the list.
- Points of an administrator count one and a half times. 1-SEC knows administrators from `identity_monitor.settings.admin_accounts` and from alerts about new administrator rights.
- An alert that you resolve, mark as false or delete no longer counts.
- Accounts are joined only by the ID that a source gives, or by a user name on one computer. The same name in two systems stays two persons. An alert without such an ID counts for nobody.
- From 60 points on, the score is `high`, from 30 on `medium`. The score says who to look at first. It is not proof.
- The list starts empty after a restart. It holds at most 10,000 persons and says how many were dropped.

`1sec alerts computers`, or `GET /api/v1/computers`, does the same for the computers that alerts name. The points and limits are the same, without the part about administrators. Upper and lower case do not matter. A short name (`web1`) and a full one (`web1.corp.example`) stay two computers, because two domains can use the same short name. An alert that names no computer counts for none.

## Passwords that are in a public leak

```yaml
modules:
  auth_fortress:
    settings:
      leaked_passwords:
        hash_file: /var/lib/1sec/pwned-passwords-sha1.txt
        online: false
```

It is off by default. Your application can ask about a password when a person sets it:

```bash
curl -s -X POST http://127.0.0.1:1780/api/v1/passwords/check \
  -H "Authorization: Bearer $KEY" -d '{"hash":"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"}'
# {"answer":"found","seen":52372427,"source":"file"}
```

Send the SHA-1 or NTLM hash, never the password. The key needs the right to send events. The answer is `found`, `not_found` or `unknown`. Treat `unknown` as "not checked". 1-SEC does not log or keep the hash, and raises no alert.

An administrator can look up many hashes at once:

```bash
1sec check --passwords hashes.txt      # lines such as ana:5BAA61E4..., or name:number:LM:NT:::
```

The output shows names and line numbers, not the hashes. A first field that looks like a hash is not shown as a name. Protect that file and delete it afterwards.

- **Local file.** Use the "Pwned Passwords" list ordered by hash, with SHA-1 or NTLM hashes. Its makers offer a free downloader. 1-SEC does not ship or load the list. It is large (tens of gigabytes), but it is searched on the disk and needs no memory.
- **Online.** With `online: true`, a hash that the file cannot answer goes to `api.pwnedpasswords.com`. Only its first 5 characters are sent, which fit about a thousand other passwords too.
- Found means that many people know this password. It does not mean that the account was broken into, and the list does not say whose password it was.
- A change of these settings needs a restart.

## Decoy accounts

A decoy is an account that nobody uses. Whoever tries to sign in with it has found its name in your directory, in a file or on a computer, or guesses names.

```yaml
modules:
  auth_fortress:
    settings:
      decoy_accounts: ["svc-payroll-old", "payroll-admin@corp.example"]
```

It is off until you name accounts. 1-SEC does not create them. Make the account yourself, give it a long random password and no rights, and let it look like a forgotten one.

| What happened | Alert |
|---|---|
| A sign-in was tried or refused | `decoy_account_tried`, High |
| Somebody asked for a Kerberos ticket that needs no password, or for a ticket of the service behind the decoy | `decoy_account_tried`, High |
| A sign-in worked, or a session, token, file share or ticket is in use | `decoy_account_used`, Critical |

Every source of sign-ins counts: SSH and Linux logs, Windows, Kerberos at a domain controller or seen by Zeek or Suricata, Okta, Entra ID, Keycloak, databases, mail, VPN and your own application. For a decoy, the Windows readers also pass on records that they leave out for other accounts, such as a good sign-in at the domain controller.

- A name without a domain, such as `svc-payroll-old`, stands for this name in every domain. `payroll-admin@corp.example` and `CORP\payroll-admin` stand for one domain only, as the log writes it. In YAML, put a name with a backslash in single quotes. An ID of the sign-in service works too.
- Upper and lower case do not count, except for accounts of a Linux computer.
- For a service account in Active Directory, you can also name its service, such as `MSSQLSvc/sql9.corp.example`.
- One account and one address give one alert a day for tries, and one more if the sign-in works. If many addresses try the same decoy, the first five, the tenth and the hundredth address give an alert.
- Do not use names such as `root`, `admin` or `backup`, which bots try all day, and no account that a person or program uses. 1-SEC warns about such names when it starts and with `1sec config --validate`.
- Do not turn off Kerberos pre-authentication for a decoy. Everybody could get a ticket for it then, and Zeek and Suricata do not show that no password was needed, so 1-SEC would say that the decoy is in use.
- Your own scanners and password checks can use a decoy too. Tell them to leave it out.
- A name that never existed works as a decoy as well, but not every sign-in service writes down attempts with unknown names.
- A change of this setting needs a restart.

## Sign-in requests on the phone

An attacker who knows a password can send one request after the other to the person's phone. The alert `mfa_fatigue_approved` is Critical when a person refused or ignored five of them within an hour and then approved one. It is Medium when all came from an address the person uses and nobody pressed "no", because that can be a slow phone. A sign-in of the person from a usual place, while the requests come from somewhere else, stays quiet.

`phishing_site_refused` (High) appears when a phishing-safe method, such as Okta FastPass, refused to work on a false page. Okta writes `system@okta.com` and not the person into that record, so the alert cannot name the person.

## Okta

[Turn on the Okta reader](optional-checks.md#follow-okta-sign-ins-and-sessions) first. Besides sign-ins, sessions and account changes it passes on these records:

| Okta record | Alert |
|---|---|
| A person reports a sign-in that was not theirs | `provider_warning`, High |
| Okta says that the risk of a person went up | High, Medium or Low, as Okta says |
| A password from a known leak was used | Medium |
| A support session in the name of another person, or another identity provider | Medium |
| A new API token | Low |
| A request from an address that Okta ThreatInsight knows | Low, once a day for each address |
| A person allows an app to read data | only when the app asks for too much or looks false |
| An administrator role for a person or a group | `privilege_escalation` |

A new token, a support session or another identity provider is High when the same account signed in from a network it never used less than a day before.

Country names and the coordinates in the record are used to judge whether a person could have travelled. A country name that 1-SEC does not know stays unknown.

The Okta reader was tested with records in the documented format, not with a live account.

## Keycloak

1. In your realm, open **Realm settings > Events**. Turn on **Save events** for user events, and **Save events** and **Include representation** for admin events. Set how long Keycloak keeps them: one day is enough for 1-SEC.
2. Create a client with **Client authentication** and **Service accounts roles** on, and every other sign-in flow off. Under **Service accounts roles**, give it `view-events`, `view-users`, `view-clients` and `view-realm` of `realm-management`. These roles can only read, and Keycloak leaves the secrets of other clients out. Without the last two, Keycloak hides the administrator roles of people and groups and does not say so. 1-SEC then writes a warning to its log, and `1sec check --accounts` reports administrators as unknown. If your realm has the client scope `kc-admin-api` (Keycloak 26.8.2 and later), add it to the client under **Client scopes** as a **Default** scope. Without it, Keycloak refuses every request with 401.
3. Set `KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET` in the environment of the engine.

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors
  sources:
    - {type: keycloak, log_path: https://sso.example.com/realms/corp, tag: keycloak}
```

Use the address of the realm. An older Keycloak may have `/auth` before `/realms`. Plain `http` works only for a Keycloak on the same computer. A change of these settings needs a restart.

The engine asks once a minute. It reads sign-ins, sign-outs, token renewals, accounts, passwords, second factors, roles and groups. The same alerts appear as for Okta where Keycloak has the record. `provider_warning` also tells when somebody turns the event log off.

- The state of the source is under `remote_sources` in `GET /api/v1/status`. `current` is good. The log of the engine gives the reason for any other state:
  - `log_off`: the realm keeps no events, or not all of them.
  - `client_refused`: the ID or the secret of the client is wrong, or it has no service account.
  - `token_refused`: the client may sign in, but not use the Admin API. Add the client scope `kc-admin-api`.
  - `role_missing`: the role `view-events` is missing.
- One poll reads at most 20,000 new entries of each log. If there are more, the state is `partial_response`.
- Keycloak does not record the browser or the country, and token renewals only if you add `REFRESH_TOKEN` to the saved types.
- If Keycloak is behind a proxy, set `--proxy-headers`. Without it, every sign-in seems to come from the proxy.
- When an administrator removes one sign-in method, Keycloak does not say which. If the person still has a password, 1-SEC reports a removed second factor. If not, it reports a removed credential.
- A role that contains other roles is judged by its own name. Use [`admin_accounts`](#administrator-roles) for such people.
- The file in `state_dir` holds user names, mail addresses and IDs of up to 20,000 users, so that a change can be compared. Only its owner can read it.

## Microsoft Entra ID

Microsoft gives the sign-in log to programs only for tenants with a P1 or P2 licence. Without one, 1-SEC reads the audit log alone and the source shows `log_off`.

1. Register an app in your tenant. Give it the **application** permission `AuditLog.Read.All` of Microsoft Graph, which can only read, and grant admin consent. With a P1 or P2 licence, add `IdentityRiskEvent.Read.All` for what Microsoft finds after a sign-in.
2. Create a client secret. Set `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET` in the environment of the engine.

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors
  sources:
    - {type: entra, log_path: contoso.onmicrosoft.com, tag: entra}   # or the tenant ID
```

A change of these settings needs a restart. The engine asks once a minute. It reads sign-ins, device codes, second factors, accounts, passwords, administrator roles, app consents, new app secrets and changes of the domain sign-in. The same alerts appear as for Okta. Microsoft's own risk level counts when your licence shows it.

Three findings of Microsoft have their own `provider_warning`. Most of them appear minutes or hours after the sign-in, so they need the permission `IdentityRiskEvent.Read.All`. Without a P2 licence, Microsoft hides the names of the first two.

| Finding of Microsoft | What it means | Alert |
|---|---|---|
| `attackerinTheMiddle` | The person signed in through a fake page that passes everything on | High |
| `anomalousToken` | A session has unusual marks. This can be wrong | Medium, or High when Microsoft calls the risk high |
| `leakedCredentials` | The password is known from a leak | Medium |

Each is told once a day for each person. A finding that Microsoft or an administrator already closed gives no alert.

**Exported files.** The `json` collector understands the same records when a file gets one record per line: as Microsoft Graph writes them, or in the form that Azure diagnostic settings send for `SignInLogs`, `NonInteractiveUserSignInLogs` and `AuditLogs`. It also reads whole lists and finished files, see [Cloud and Kubernetes audit logs](connect-your-systems.md#cloud-and-kubernetes-audit-logs). One record gives one event. Daily work and changes that were refused stay in the event list for your own rules and give no alert.

- An app that gets a permission to hand out roles, such as `RoleManagement.ReadWrite.Directory`, counts as a new administrator.
- Renewals that a program makes without the person do not count as sign-ins. Wrong passwords, passwords that a program sends and old protocols do count.
- Sign-ins of apps and managed identities are not judged.
- Somebody who switches on a role they are allowed to use for some hours (PIM activation) gives no alert. A new role for a person does, also through PIM.
- No record starts an action on this computer, because the address in it called Microsoft.
- A group that gives administrator rights is not recognised. Name such people under [`admin_accounts`](#administrator-roles).
- If the engine was away, it reads one hour of the log per step, or less when there is very much in it, and at most the last 7 days.
- `log_off` only tells about the missing sign-in log and raises no alert.
- Only the worldwide Microsoft cloud is supported, not the ones for China or the US government.
- This was tested with the records in Microsoft's documentation, not with a live tenant.

## Microsoft 365

A thief who has a mailbox often sets a rule that hides the answers of other people, or sends a copy of every mail away. This source reads such changes in Exchange, OneDrive and SharePoint.

| What happened | Alert |
|---|---|
| A new rule deletes all mail, or moves mail about invoices or security out of sight | `mailbox_rule`, High |
| A rule or a setting of the mailbox sends mail to another organisation | `mailbox_rule`, Medium |
| Somebody gives a right to a mailbox to themselves, or opens a folder to everybody | `mailbox_right`, Medium |
| A person gets a right to the mailbox of another person | `mailbox_right`, Low |
| A link opens a file to everybody, without signing in | `open_link`, Low, once a day for each person |

Rules that only sort mail, forwarding inside your own organisation, shared calendars and links for your own company give no alert.

**Ask Microsoft directly.**

1. Turn auditing on for your organisation, if it is off: `Get-AdminAuditLogConfig` shows `UnifiedAuditLogIngestionEnabled`.
2. Use the app of [Microsoft Entra ID](#microsoft-entra-id), or register one. Give it the **application** permission `ActivityFeed.Read` of the **Office 365 Management APIs**, and grant admin consent. It can only read.
3. Set `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET` in the environment of the engine.

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors
  sources:
    - {type: office365, log_path: 00000000-0000-0000-0000-000000000000}   # the tenant ID
```

At the first start, 1-SEC asks Microsoft to hand out the logs `Audit.Exchange` and `Audit.SharePoint` to your app. It asks again when somebody switches this off while the source is set up, and writes that to its log. To stop it for good, remove the source or the permission of the app. This is the only thing it changes. The first records can take up to 12 hours, and later ones often come an hour or more after the event. If the engine was away, it reads on, at most 7 days back.

**Exported files.** The `json` collector reads the same records from a file. In PowerShell for Exchange Online:

```powershell
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-1) -EndDate (Get-Date) -ResultSize 5000 `
  -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules,Set-Mailbox,New-TransportRule,Add-MailboxPermission,AnonymousLinkCreated |
  ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 audit.json
```

Put finished files into a folder and name it with `whole_files: true`, see [Cloud and Kubernetes audit logs](connect-your-systems.md#cloud-and-kubernetes-audit-logs).

- The alerts only tell. They never block an address or stop an account.
- The state `log_off` means that Microsoft does not hand out at least one of the two logs. Check step 1 and the permission of the app. 1-SEC asks again every 15 minutes.
- A file of records that cannot be read is tried five times, or for about an hour when Microsoft reports a fault of its own. Then 1-SEC leaves it out, writes that to its log and goes on.
- Microsoft does not describe what its record of a rule made in Outlook (`UpdateInboxRules`) holds. 1-SEC reads the parts that are known.
- Sign-ins come from the source `entra`, not from here.
- Only the worldwide Microsoft cloud is supported.
- **Not tried with a real account.** Tested with records in the form that Microsoft documents (`tests/real/office_log.py`) and with a stand-in for its server.

## Old ways of signing in

- `legacy_sign_in` (Medium): an account signed in at Entra ID with an old protocol such as IMAP or SMTP, which cannot ask for a second factor. Each account and protocol is told once in 30 days, or again after a restart.
- `ntlmv1_sign_in` (Low): an account signed in with the first version of NTLM, whose answers give away the password hash. It is told once a day for each account. This needs the version in the event, as `lm_package` with the value `NTLM V1` from the Windows record 4624. Sessions without a name are left out, because they always use it.

## End sessions or stop an account

1-SEC can act at Keycloak, Okta or Microsoft Entra ID when an alert says that somebody else uses an account. This is off by default and no preset turns it on.

| Action | Keycloak | Okta | Entra ID |
|---|---|---|---|
| `end_sessions` | Ends all sessions of the person | Ends the Okta sessions. A session of a single application can go on | Ends all sessions within some minutes. Not for guests, whose sessions belong to another organization |
| `suspend_user` | Turns the account off | Suspends the account | Turns the account off |
| `require_new_password` | Asks for a new password at the next sign-in | Expires the password | Not offered. Entra ID asks for a new password only when somebody sets one first |

An access token that an application already holds works until it expires. Use `end_sessions` together with one of the other two.

1. Create a second client or token for writing. It must not be the one that reads the log.
   - Keycloak: a client with a service account that has `manage-users` and `view-users` of `realm-management`. Set `KEYCLOAK_WRITE_CLIENT_ID` and `KEYCLOAK_WRITE_CLIENT_SECRET`. This role can change every ordinary user of the realm, so keep the secret as safe as an administrator password. This client needs the client scope `kc-admin-api` too, if your realm has it.
   - Okta: a token of an account whose role may only end sessions, suspend users and expire passwords. Set `OKTA_WRITE_API_TOKEN`.
   - Entra ID: another app registration with the **application** permissions `User.Read.All`, `User.RevokeSessions.All` and `User.EnableDisableAccount.All`. Set `ENTRA_WRITE_CLIENT_ID` and `ENTRA_WRITE_CLIENT_SECRET`. Microsoft does not let such an app turn off most administrators; the history then shows the refusal.
2. Add the service and the rule:

```yaml
enforcement:
  enabled: true
  dry_run: true
  approval_gate:
    enabled: true
  identity_providers:
    - type: keycloak            # or okta, with address: example.okta.com; or entra, with the same name of the tenant as in log_path
      address: https://sso.example.com/realms/corp
      protected_users: [emergency-admin]
      max_people_per_hour: 3    # the usual number; at most 50
  policies:
    auth_fortress:              # replaces the rules of the preset for this module
      enabled: true
      min_severity: HIGH
      actions:
        - {action: end_sessions, min_severity: HIGH}
```

3. Restart the engine. It does not start when a setting is wrong or the secret is missing.
4. Look at `1sec enforce history` for some days. Then set `dry_run: false`.

These rules always hold:

- **A person approves every action** with `1sec enforce approvals approve <id>`, which shows the account first. `skip_approval` and `auto_approve_above` do not count here, and an action cannot be a step of a chain.
- Only an account that the built-in reader of the same service reported can be changed. An event from the API, syslog or a log file cannot start it.
- The alert must be High or Critical, and it must name the account that the attacker works with: a sign-in from a strange place after an attack sign, an approved sign-in after many refusals, a second factor that the account removed itself after a strange sign-in, a stolen session or token, a [decoy](#decoy-accounts) that is in use, a closed or long unused account that is active again, or a takeover step at the service.
- All other alerts offer no such action, because the person may be the victim. Examples are guessed passwords, refused sign-in requests, and a second factor that somebody else removed. If one administrator removes the factors of many people, the action is for this administrator, if the log names the account.
- The accounts in `protected_users` and the account of the write access are never changed. 1-SEC asks the service for the current name before it acts. Name your emergency administrator here.
- At most three persons are changed within an hour. A restart starts a new hour.

1-SEC does not undo these actions. Turn the account on again in Keycloak, Okta or Entra ID. An account that comes from your own Active Directory must be turned off there too, or the next synchronization can turn it on again. The Okta and Entra ID actions follow the public description of their API and were not tried with a real account.

## Accounts and groups on Linux

The readers `authlog` and `journald` also read what `useradd`, `usermod`, `userdel`, `gpasswd`, `passwd`, `chpasswd` and `chsh` write into the sign-in log. No setting is needed.

| What happened | Alert |
|---|---|
| An account was added to `sudo`, `wheel`, `admin` or `root` | `privilege_escalation`, High. The text says when the account is new |
| Added to `docker`, `lxd`, `incus-admin`, `libvirt`, `disk` or `shadow`, which lead to root | `privilege_escalation`, Medium |
| An account other than `root` has the number 0 | `second_root_account`, High |
| An account without a command line got one | `account_weakened`, Medium. `chsh` does not log the old one: if it was not seen before, this is Low, and only for names of programs such as `www-data` |
| A new account | `host_account_created`, Low. The tenth and the hundredth within a day give the next alerts |
| The password of an older account was changed | `account_mutation`, Low |

Accounts that an installer makes for a program (number below 1000, no shell) stay in the event list without an alert. If one account is added to several groups, the strongest group counts.

Not seen: a direct edit of `/etc/passwd` or `/etc/group`, accounts from LDAP or another directory, and systems whose tools do not write to the sign-in log, such as Alpine with BusyBox. Any local user can write lines into a plain log file with `logger`. The journal reader checks which program wrote a line.

## Administrator roles

An alert `privilege_escalation` is High for a role with full control and Medium for a role that covers one area, such as "Application administrator". Lists of roles are read role by role. "Read-only administrator" is not an administrator role. Windows groups are recognised by their number, so the language of Windows does not matter.

If nobody reports who your administrators are, list them. Alerts about these accounts are one step higher:

```yaml
modules:
  identity_monitor:
    settings:
      admin_accounts: [ana@example.com, 00u1abcd]
```

## Accounts that nobody used

Turn on [account tracking](optional-checks.md#follow-accounts-after-offboarding). With `state_file`, the dates survive a restart. The first sign-in after `dormant_days` (90) gives the alert `dormant_account_active`: Medium, or High for administrators and service accounts.

If the source sent nothing for more than seven days in a row, those days do not count, because the account may have been used. When too few days are left, the alert is Low and says so.

An account that 1-SEC never saw before gives no alert. On Linux, sign-in logs hold only names, so the name stands for the account on that computer; a log that mixes several computers mixes their accounts too. When all `max_accounts` places are taken, the accounts that were unused the longest are forgotten first.
