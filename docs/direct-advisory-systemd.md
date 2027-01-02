# Direct AI advisory on Linux

Optional direct provider connections can be configured independently for
**triage** and **deep analysis**. They are off unless an administrator
provisions both the configuration and the matching managed credentials.

| Provider | Supported model string | Metadata check |
| --- | --- | --- |
| DeepSeek | `deepseek-flash` | [List models](https://api-docs.deepseek.com/api/list-models/), rolling alias only |
| Google Gemini | `gemini-4-hydrogen` | [Get model](https://ai.google.dev/api/models), requires text generation support |
| Anthropic Claude | `claude-haiku-5-5` | [Get model](https://platform.claude.com/docs/en/api/models/retrieve) |
| OpenAI | `gpt-6-luna` | [Retrieve model](https://developers.openai.com/api/reference/resources/models/methods/retrieve) |

These routes are separate from the ordinary Gemini integration, OpenRouter
and the loopback profiles. Selecting an unavailable direct route does not
switch to another provider. The built-in defensive rules continue
independently of every AI setting.

## Provision and check a scoped credential

Use the same verified Linux binary and non-root `1sec.service` unit as the
[Linux server setup](openrouter-systemd.md), from the unpacked verified
Linux archive. Do not install it over an existing installation without
reviewing the unit and config paths. The direct settings session uses
`1sec-direct-provider-settings.service`, not the engine unit.

Before provisioning, review the provider's current data handling, billing
limits and per-request pricing for the dedicated project/workspace. Start
with a small explicit total attempt allowance for each route. The
administrator-managed provider budget is separate from 1SEC, which
records a finite total number of attempts and does not verify a dollar cap.
DeepSeek's rolling model alias and provider retention require a separate
review; a result for the alias does not establish an exact model revision.

Use a separate dedicated API key per provider and purpose. If two current
managed slots accidentally contain the same key, neither route sends it.
Provision each using the encrypted systemd credential procedure linked
above. Change the credential name and target path to
`1sec-direct-<provider>-<purpose>` and
`/etc/credstore.encrypted/1sec-direct-<provider>-<purpose>.cred`.
Keep key bytes out of YAML, arguments, environment, terminal output and chat.
Use the provider-specific key shape, not the OpenRouter example pattern.

For example, after provisioning an OpenAI triage key:

```sh
sudo systemd-run --unit=1sec-direct-provider-settings.service --wait --pipe --collect \
  --service-type=exec -p DynamicUser=yes -p NoNewPrivileges=yes \
  -p ProtectHome=yes -p ProtectSystem=strict -p PrivateDevices=yes \
  -p 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' \
  -p 'LoadCredentialEncrypted=1sec-direct-openai-triage:/etc/credstore.encrypted/1sec-direct-openai-triage.cred' \
  /usr/local/bin/1sec console --direct-provider-settings openai triage
```

The check contacts only the vendor's fixed model-metadata endpoint after
the exact managed credential is admitted. It does not run inference,
modify settings, confirm vendor retention, or expose the credential. The
ordinary console does not run that check or advertise an unavailable route.

## Activate a reviewed route

In the engine's service drop-in, add one `LoadCredentialEncrypted=`
line for each selected provider and purpose, matching exactly the slot
checked above. For example:

```ini
[Service]
LoadCredentialEncrypted=1sec-direct-openai-triage:/etc/credstore.encrypted/1sec-direct-openai-triage.cred
LoadCredentialEncrypted=1sec-direct-anthropic-deep_analysis:/etc/credstore.encrypted/1sec-direct-anthropic-deep_analysis.cred
```

The engine uses the standard `StateDirectory=1sec` for its permissions-
scoped attempt records. Do not copy another installation's credentials
or attempt history or repoint this service at a shared state directory.

In the reviewed YAML, set these fields under
`modules.ai_analysis_engine.settings` and enable the module. Example
starting point, left inactive pending the operator's choices:

```yaml
direct_advisory:
  confirm_sanitized_external_advisory: false
  triage:
    provider: openai
    model: gpt-6-luna
    approved_total_attempts: 10
    confirm_retention_and_price_reviewed: false
  deep_analysis:
    provider: anthropic
    model: claude-haiku-5-5
    approved_total_attempts: 5
    confirm_retention_and_price_reviewed: false
```

Either purpose can be omitted. For DeepSeek, the route also requires
`confirm_rolling_model_alias: true` after reviewing that its model alias
may change over time. Set true only for the policy reviews actually
performed and approve only the intended finite attempt totals.

Verify the reviewed config with `1sec up --config /etc/1sec/config.yaml
--dry-run` before any activation. The plain validation does not confirm
model access or send a model request. Unrecognized advisory selectors
disable advisory rather than using legacy Gemini. Keep write-capable API
access, remote commands, Fleet, collectors, and enforcement separate
from this switch.

One request carries only the purpose plus canonical event type, category
and severity enums. The triage route receives one registered signal.
The separate deep-analysis route receives recent distinct high-severity
registered signals within a 15-minute window; it does not depend on the
triage result. Responses are reduced to allowlisted review hints in the
service journal. They cannot run an action; they are not forwarded as
alerts or incidents. Free-form event text, addresses, host/user IDs, keys
and original telemetry are never sent to the advisory model.

## Combine distinct purposes

Choose one route per purpose. For example, keep only `triage` in
`direct_advisory` and choose one of the following for deep analysis:

- Put `deep_analysis` in `openrouter_purposes` using its
  [reviewed settings and separate credential](openrouter-systemd.md#select-different-openrouter-models-for-triage-and-deep-analysis).
- Put `deep_analysis` in `local_advisory_purposes`, choosing exactly one
  preloaded [loopback runtime profile](local-advisory.md):

  ```yaml
  local_advisory_purposes:
    deep_analysis:
      llama_cpp:
        endpoint: http://127.0.0.1:1781
        model: loaded-local-alias
  ```

The same fields work in the opposite order: local or OpenRouter for
triage and direct for deep analysis. Both purposes can also use separate
local entries. The scoped local routes inherit the same requirements for
numeric HTTP loopback, an explicitly loaded alias and runtime-specific
isolation confirmation. The alias stays on the host.

Omit a purpose to keep it off. To turn all AI off, disable the AI
Analysis Engine module; the defensive rules remain on. Do not combine
the scoped groups with the old unscoped OpenRouter or local profile.
A repeated purpose, unsupported runtime or invalid shape leaves advisory
disabled, not partially activated. A configured route that later fails
never borrows the other route's provider, key, model or attempt allowance.

## Explain alerts with a direct provider

[`1sec alerts explain`](local-advisory.md#ask-a-model-what-an-alert-means) is a
separate purpose that sends the details of one alert when a person asks for it.
Names and addresses are replaced by placeholders first. Without systemd, keep the key
[in a file](local-advisory.md#keep-the-key-of-a-cloud-model-in-a-file). With it,
provision a key of its own with the credential name `1sec-direct-<provider>-alert_explain`, for example:

```ini
[Service]
LoadCredentialEncrypted=1sec-direct-anthropic-alert_explain:/etc/credstore.encrypted/1sec-direct-anthropic-alert_explain.cred
```

```yaml
modules:
  ai_analysis_engine:
    settings:
      alert_explain:
        confirm_alert_details_shared_cloud: true
        direct:
          provider: anthropic
          model: claude-haiku-5-5
          approved_total_attempts: 200
          confirm_retention_and_price_reviewed: true
```

DeepSeek also needs `confirm_rolling_model_alias: true`. One question uses at most
10,000 input tokens and 900 output tokens, and one of the approved attempts. A key
that another purpose uses is refused.

## Read status or stop

Read the intended service journal to distinguish an accepted advisory
reply, denied key, unavailable model, timed-out request, or exhausted
attempt allowance. A provider may reject inference even after listing the
model. Neither a listed model nor an accepted reply establishes protection.

The engine persists each counted attempt before the inference call;
timeouts, cancellations after reservation, and lost responses are not
refunded. Restarts and key changes do not reset a provider/purpose
allowance. Increase a reviewed ceiling explicitly if appropriate. Do not
delete or edit the attempt ledger to reopen it. A missing/invalid storage
capability disables that advisory route.

Revoke the provider key to stop further use of that credential. To rotate,
replace the encrypted credential using the administrator's reviewed
procedure, then restart only the intended service to reload the managed
snapshot. Re-run the metadata check for the replacement. To disable a
route, remove its YAML selection and drop-in entry, then restart at a
reviewed maintenance point. None of these changes is made by setup.
