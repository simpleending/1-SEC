# OpenRouter advisory on a Linux server

This is an optional, non-root system service for local detection plus a limited
external advisory. It is not an installer for privileged collectors or
enforcement. No service, provider, or credential is enabled by installing
1SEC. The default console stays offline. OpenRouter is not a Windows
credential setup or part of the rules-only configuration flow.

The catalog lists candidate model IDs, not approved routes. Sending requires an
exact, reviewed model and endpoint. The `:free` variants and OpenRouter model
routers (including `openrouter/free` and `openrouter/auto`) are not supported.
Vendor catalog availability does not establish this engine's privacy, request
quota, or zero-cost admission. If the
selected route is unavailable, rule-based protection continues without a paid
or alternate-provider fallback.

## 1. Review scope and prepare an operator-managed key

Use a Linux **system** systemd manager (v250 or later; the host must support
read-only service credential mounts), your verified 1SEC binary as a
root-owned executable at `/usr/local/bin/1sec`, and a dedicated non-root
system account and group both named `onesec`, without a login shell. Use fresh
engine state at `/var/lib/1sec` or review ownership of that exact existing
service state separately before letting systemd manage it. `sudo 1sec service install`
makes all of this with the same unit file; see [Run 1-SEC as a service](service.md).

In OpenRouter, have the account administrator create a dedicated standard
inference key with a small, positive, non-resetting USD limit. Do not use a
management/provisioning key, shared key or BYOK route. Confirm the account
privacy settings or the guardrail **assigned to this key** enforce **ZDR
only**, with Safety Retention excluded for the selected model group. Recheck
after changing the key, model, route or policy; disable the advisory if
you cannot confirm the policy. 1SEC does not verify this account setting.
OpenRouter documents conditions such as its statutory abuse-screening
exception; neither this review nor routing flags guarantee zero retention.
See the [OpenRouter data policies](https://openrouter.ai/docs/guides/features/zdr).

The standard setup surface passes the credential to systemd, not to a 1SEC
prompt. In a private administrator terminal on the intended host, use a
trusted root Bash session approved for secret entry, without command tracing
or terminal or input recording. Do not disable required audit controls. For initial provisioning only
(does not overwrite an existing credential):

```bash
(
  set +x +a
  set -euo pipefail
  umask 077
  dir=/etc/credstore.encrypted
  target=$dir/1sec-openrouter-advisory.cred
  [[ -d "$dir" && ! -L "$dir" ]] || exit 1
  # Use only an administrator-owned store; do not change a shared store's permissions.
  [[ $(stat -c '%u:%a' -- "$dir") =~ ^0:(700|750|755)$ ]] || exit 1
  [[ ! -e "$target" && ! -L "$target" ]] || exit 1
  work=$(mktemp -d -- "$dir/.1sec-openrouter.XXXXXXXX")
  trap 'rm -f -- "$work/credential"; rmdir -- "$work"' EXIT
  unset one_sec_provider_key
  builtin read -r -s -t 120 -p 'Dedicated capped OpenRouter key: ' one_sec_provider_key </dev/tty
  builtin printf '\n' >/dev/tty
  [[ "$one_sec_provider_key" =~ ^sk-or-v1-[a-zA-Z0-9_-]{16,192}$ ]] || exit 1
  builtin printf '%s\n' "$one_sec_provider_key" |
    systemd-creds encrypt --with-key=host --name=openrouter-advisory - "$work/credential"
  unset one_sec_provider_key
  chmod 0600 -- "$work/credential"
  ln -T -- "$work/credential" "$target"
)
```

Create the standard root-owned credential store first if it does not exist
(e.g., `install -d -o root -g root -m 0700 /etc/credstore.encrypted`, only
on an unused path). Keep the key out of arguments, environment, config,
history, ordinary stdout, chat and logs. Do not use `systemd-creds cat`
or `decrypt` to check it. The ciphertext is bound to its name and host.
See [systemd-creds](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html).

## 2. Open the separately scoped setup console

The administrator can explicitly invoke the read-only provider settings
session. It uses its own temporary non-root systemd service, never starts
the 1SEC engine and does not expose or change the credential.

```sh
sudo systemd-run --unit=1sec-openrouter-settings.service --pty --wait --collect \
  --service-type=exec -p DynamicUser=yes -p NoNewPrivileges=yes \
  -p ProtectHome=yes -p ProtectSystem=strict -p PrivateDevices=yes \
  -p 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' \
  -p 'LoadCredentialEncrypted=openrouter-advisory:/etc/credstore.encrypted/1sec-openrouter-advisory.cred' \
  /usr/local/bin/1sec console --openrouter-settings
```

The console will not offer a provider without this exact non-root,
read-only credential mount. List the admitted account models, choose one
exact provider endpoint and review the priced settings. Type to filter models.
Test Connection checks the selected model, route, displayed prices and
remaining key budget for one request: it does not run inference,
prove the account privacy policy, or turn the route into a live connection.
Press **A** to review the inactive settings, then **E** to print the complete
nonsecret YAML after the interactive screen closes, so it can be copied as
one block. The settings session does not save or activate config or change
credentials. If a metadata endpoint denies the key, do not substitute a
management key or fall back to another provider. If the selected local cap
is below the provider key's finite ceiling, provision a smaller dedicated
provider limit or explicitly review the intended local cap again.

## 3. Review the config and activate separately

Use a new local rules-only config as a starting point. Keep API binds on
loopback; do not enable unauthenticated writes, exposed ingestion, cloud
commands, or enforcement as part of this setup. Make the reviewed config
root-owned and readable only by root and the service group (e.g. 0640).
The server config belongs at `/etc/1sec/config.yaml`.

Apply the exact endpoint/model/prices from the draft to
`modules.ai_analysis_engine.settings.openrouter` and enable the
`ai_analysis_engine` module. Admins who accept external advisory inputs can
explicitly set `confirm_external_advisory: true`; independently set
`confirm_zdr_only_policy_reviewed: true` only after completing step 1 for
that key and model group. Neither confirmation comes from model discovery.
Leave both unset or false until reviewed. Do not configure another advisory
route in the same module. Never put the key in this YAML.

Before installing or activating the unit, validate the reviewed config
with `/usr/local/bin/1sec up --config /etc/1sec/config.yaml --dry-run`.
Use the clean local configuration with remote features and identity/audit
registries disabled: validation still constructs any enabled registries. It
does not start the service, read the provider credential or make a
provider request. Review the [unit](../packaging/systemd/1sec.service)
and [credential drop-in](../packaging/systemd/1sec.service.d/20-openrouter-advisory.conf).
Install them only for the intended `1sec.service` as conventional root-owned
system units, preserving any previously installed service or drop-ins.
Run `systemd-analyze verify /etc/systemd/system/1sec.service` on the
target system, then explicitly decide when to reload and start it. This is
not an enable-on-install recipe. Use [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
and [systemd-run](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html)
for distro-specific details.

In the service journal, "configured" always means unverified. The advisory
sends only canonical event type, category and severity after independent key
cap, current exact-route/price, privacy review and opt-in checks; it never
sends event contents, identities, addresses or logs. OpenRouter still sees
the connection's network address. Stale/changed route metadata, denial,
bad response, or exhausted budget keeps the advisory unavailable rather
than switching providers. A verified advisory is a log entry for human
review, not an alert or response action. Local rules run regardless.

To pause, remove/disable the advisory config and credential drop-in and
restart at a reviewed maintenance point; revoking the dedicated provider key
also blocks further provider use. Handle key rotation as a separate reviewed
admin change. The ordinary rules path needs no provider key. Never loosen
mount checks or substitute env/argv keys if Linux rejects the credential
mount.

## Select different OpenRouter models for triage and deep analysis

The original `openrouter` advisory block above is unchanged. To
configure separate triage/deep routes instead, use `openrouter_purposes`
and omit the original block. Either purpose can be omitted or assigned
to a [separate direct or scoped local route](direct-advisory-systemd.md#combine-distinct-purposes).
Only one route may own the same purpose. A failed route never uses the
other purpose's model or credential.

Provision a different dedicated, finite, non-resetting OpenRouter key
with the reviewed ZDR-only policy for each purpose. Use the same encrypted
provisioning process above with these names and matching paths:

| Purpose | Credential name | Ciphertext in `/etc/credstore.encrypted/` |
| --- | --- | --- |
| `triage` | `openrouter-triage` | `openrouter-triage.cred` |
| `deep_analysis` | `openrouter-deep-analysis` | `openrouter-deep-analysis.cred` |

For the settings session, replace the single advisory credential and
command in step 2 for the desired purpose. Example for triage:

```sh
sudo systemd-run --unit=1sec-openrouter-settings.service --pty --wait --collect \
  --service-type=exec -p DynamicUser=yes -p NoNewPrivileges=yes \
  -p ProtectHome=yes -p ProtectSystem=strict -p PrivateDevices=yes \
  -p 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' \
  -p 'LoadCredentialEncrypted=openrouter-triage:/etc/credstore.encrypted/openrouter-triage.cred' \
  /usr/local/bin/1sec console --openrouter-purpose-settings triage
```

For deep analysis, use the other credential and the selector
`--openrouter-purpose-settings deep_analysis`. Test Connection and export
behave as above, but the inactive export is nested under
`openrouter_purposes.<purpose>`. Combine reviewed snippets under the same
`openrouter_purposes` parent in
`modules.ai_analysis_engine.settings`, keeping each purpose's full
nine-field settings separate. The two review decisions and the model,
route and cap are applied per purpose. Check the reviewed complete config
with `1sec up --config /etc/1sec/config.yaml --dry-run`, as above.

The engine unit's drop-in should load only the purpose credentials in
use instead of the original advisory credential. Installing or unpacking
1SEC does not load them automatically. The runtime rejects both routes
before a provider request if their current protected slots contain the
same key, even across a restart. Each purpose has a separate local
reservation and independently checked upstream cap. A key is never
tried on the other route.

Triage receives one registered signal. Deep analysis receives a short
summary of distinct recent high-severity registered signals from a
15-minute window without waiting on triage. Both send only type, category
and severity enums and the selected purpose. Both produce fixed review
hints for the local journal; neither can publish an alert or take action.
The deterministic rules are independent.

## Use OpenRouter for a second opinion

The [second opinion on chat messages](local-advisory.md#ask-a-second-opinion-on-chat-messages)
is a separate purpose. Unlike the advisories above, it sends the text of unclear
chat messages to OpenRouter and to the provider that you choose. Its answer can
raise a medium warning that never blocks.

The short way, on every system, is a key in a file and one command:
`1sec ai connect openrouter maker/model --key-file /etc/1sec/chat.key`. It looks up the
provider and the prices itself. See
[the guide](local-advisory.md#ask-a-second-opinion-on-chat-messages). To keep the key in
the systemd service on Linux instead:

1. Create another dedicated, capped, non-resetting key with the reviewed
   ZDR-only policy. Provision it as in step 1 with the credential name
   `openrouter-message-review`. A key that another purpose uses is refused.
2. Load it in the engine unit's drop-in:

   ```ini
   [Service]
   LoadCredentialEncrypted=openrouter-message-review:/etc/credstore.encrypted/openrouter-message-review.cred
   ```

3. Look up the exact model, provider and prices in a settings session as in
   step 2. That session belongs to another purpose, so copy only the nine fields.
4. Put them under `llm_firewall`, not under `ai_analysis_engine`:

   ```yaml
   modules:
     llm_firewall:
       settings:
         second_opinion:
           confirm_message_text_shared: true
           max_per_hour: 120
           openrouter:
             # the nine fields from the settings session
   ```

Every question reserves the price of 6,000 input tokens and 64 output tokens
from `key_limit_micros` until the engine restarts. A typical question costs
less. When the reserve or the key is used up, the second opinion stops and the
built-in checks continue.

## Use OpenRouter to explain alerts

[`1sec alerts explain`](local-advisory.md#ask-a-model-what-an-alert-means) is a
separate purpose. It sends the details of one alert when a person asks for it.
Names and addresses are replaced by placeholders first.

1. Create another dedicated, capped, non-resetting key with the reviewed
   ZDR-only policy. Provision it as in step 1 with the credential name
   `openrouter-alert-explain`. A key that another purpose uses is refused.
2. Load it in the engine unit's drop-in:

   ```ini
   [Service]
   LoadCredentialEncrypted=openrouter-alert-explain:/etc/credstore.encrypted/openrouter-alert-explain.cred
   ```

3. Put the nine fields from a settings session under `alert_explain`:

   ```yaml
   modules:
     ai_analysis_engine:
       settings:
         alert_explain:
           confirm_alert_details_shared_cloud: true
           max_per_hour: 20
           openrouter:
             # the nine fields from the settings session
   ```

Every question reserves the price of 10,000 input tokens and 900 output tokens
from `key_limit_micros` until the engine restarts. A typical question costs less.
If one question could cost more than `key_limit_micros`, the settings are refused.
