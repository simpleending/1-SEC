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
