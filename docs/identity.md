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

Each person gets one such alert a day. If another alert already tells about the same sign-in, this one stays quiet. If many people come from one new network on one day, only the first, the tenth and the hundredth give a Low alert.

- Okta gives the country. Keycloak and sign-in logs of a server do not. For them, add a country list as a CSV file with `first address,last address,country code` in each line. The free "IP to Country Lite" list of DB-IP has this form. 1-SEC does not ship it, load it or update it. Read its licence first.
- An attacker with the same browser and system, in the same country, looks like the person. This check does not find them.
- The state file holds a hash in place of each name, parts of addresses (the first three numbers), countries and browsers. Only its owner can read it. Delete it to forget everything.
- After a restart, the other sign-in checks also know the usual networks again.
- A change of these settings needs a restart.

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

The Okta and Entra ID readers were tested with records in the documented format, not with a live account.

## Keycloak

1. In your realm, open **Realm settings > Events**. Turn on **Save events** for user events, and **Save events** and **Include representation** for admin events. Set how long Keycloak keeps them: one day is enough for 1-SEC.
2. Create a client with **Client authentication** and **Service accounts roles** on, and every other sign-in flow off. Under **Service accounts roles**, give it `view-events` and `view-users` of `realm-management`. These roles can only read.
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

- If Keycloak keeps no events, the source shows `log_off` under `remote_sources` in `GET /api/v1/status`.
- One poll reads at most 20,000 new entries of each log. If there are more, the state is `partial_response`.
- Keycloak does not record the browser or the country, and token renewals only if you add `REFRESH_TOKEN` to the saved types.
- If Keycloak is behind a proxy, set `--proxy-headers`. Without it, every sign-in seems to come from the proxy.
- When an administrator removes one sign-in method, Keycloak does not say which. If the person still has a password, 1-SEC reports a removed second factor. If not, it reports a removed credential.
- A role that contains other roles is judged by its own name. Use [`admin_accounts`](#administrator-roles) for such people.
- The file in `state_dir` holds user names, mail addresses and IDs of up to 20,000 users, so that a change can be compared. Only its owner can read it.

## Accounts and groups on Linux

The readers `authlog` and `journald` also read what `useradd`, `usermod`, `userdel`, `gpasswd`, `passwd`, `chpasswd` and `chsh` write into the sign-in log. No setting is needed.

| What happened | Alert |
|---|---|
| An account was added to `sudo`, `wheel`, `admin` or `root` | `privilege_escalation`, High. The text says when the account is new |
| Added to `docker`, `lxd`, `incus-admin`, `libvirt`, `disk` or `shadow`, which lead to root | `privilege_escalation`, Medium |
| An account other than `root` has the number 0 | `second_root_account`, High |
| An account without a command line got one | `account_weakened`, Medium |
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
