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
