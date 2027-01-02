# Local AI advisory

This is an optional review aid. It does not detect a confirmed compromise,
change rule results or severities, create security alerts, notify webhooks,
or take containment actions. Keep rule-based protections enabled.

The [second opinion on chat messages](#ask-a-second-opinion-on-chat-messages)
is a separate option with other rules. It sends message text and can raise a
warning. So is [asking a model what an alert means](#ask-a-model-what-an-alert-means):
it sends alert details, and only when a person asks.

## Review AI sharing

In 0.7.2, run `1sec config --validate --explain-ai` to see the
AI Analysis Engine settings selected by normal config resolution. Add
`--config <path>` to require a specific file. Without an explicit file,
validation may use defaults. Use the default table format and omit
`--json`, `--output` and `--show-secrets`.

Read the destination for each purpose separately. For example, a loopback
triage route can coexist with external deep analysis. A single advisory
route appears on its own. An omitted purpose has no declared route. If
the preview cannot interpret a declaration, check the settings before
drawing conclusions about sharing.

- Triage uses one registered signal. Deep analysis can summarize distinct
  high-severity signals from the last 15 minutes.
- Local, direct and OpenRouter advisory inputs use event type, category
  and severity. Purpose-specific external requests also identify their
  purpose. Legacy Gemini has a separate metadata policy.
- A loopback listener can forward data. External services can see the
  connection address. OpenRouter may share requests with a downstream
  provider.

The preview uses fixed labels and omits endpoints, models and keys.
It makes no model request. Validation success does not prove that a
route is approved, active or isolated. It cannot establish delivery,
retention or the settings of a running process. Review Fleet and on-demand
exposure explanations separately. If validation fails, omit `--explain-ai`
to see ordinary diagnostics in a private terminal.

If a second opinion is configured, the preview adds its route and says that
message text is sent. It does the same for `alert_explain` and alert details.

## Create a configuration

Run this command for a trusted llama.cpp runtime you already operate on the
same machine. Use its actual port and explicit model alias, not a filename.

```sh
1sec setup --local-advisory llama_cpp --endpoint http://127.0.0.1:9931 --model my-local-alias --config ./local.yaml
1sec up --config ./local.yaml --dry-run
```

The setup command writes a new local-only file with rules in dry-run mode.
It refuses to overwrite an existing config. It does not install a model,
call the runtime, or start the engine. For Ollama, LM Studio and MLX-LM,
use the selector and model identifier below and add
`--confirm-isolated-runtime` only after confirming the runtime is isolated.

To keep an existing configuration, edit its AI settings instead of replacing
the file. Here is the llama.cpp section:

```yaml
modules:
  ai_analysis_engine:
    enabled: true
    settings:
      llama_cpp:
        endpoint: "http://127.0.0.1:9931"
        model: "my-local-alias"
```

`1sec up --config <file> --dry-run` checks local settings without contacting the
model. Restart the engine with your reviewed config to activate changes. Only a
numeric `127.0.0.1` or `[::1]` HTTP origin with an explicit port is accepted; no
path, account credential, proxy, discovery, or cloud fallback. Use a dedicated
loopback listener you control. Loopback alone does not establish the identity
of the listening process, or that it cannot relay to another service.

Any enabled runtime block below explicitly selects loopback-only advisory for that engine
run. Gemini settings are not changed, removed or used in this mode, including
after configuration errors or a runtime outage. Removing the local block
does not activate Gemini. Only select legacy Gemini explicitly, with one
reviewed project credential and the local block removed, after reviewing
external metadata sharing. Restart after a deliberate mode change.

## Runtime selectors

Use exactly one block under `settings` with the exact lower-case selector
shown below. Case or surrounding whitespace mistakes are rejected instead of
starting the legacy provider. Every block requires `endpoint`
and `model`. The three other selectors also require
`confirm_isolated_runtime: true`. Set that only for a dedicated listener you
control, with the approved model already loaded and independently enforced
no-egress policy. It records operator confirmation, not a measured guarantee.
The connector never calls discovery, download or model-management routes.
Disable on-demand loading on the runtime: sending an inference request is not
a proof that the requested model was already loaded.
Do not remove authentication from an existing service to use a connector
that sends no credentials.

| Selector | Configured `model` | Runtime setup and reply classification |
| --- | --- | --- |
| `llama_cpp` | An explicit short model alias | [Llama.cpp v1.1.1](https://github.com/ggml-org/llama.cpp/blob/v1.1.1/tools/server/README.md#post-v1chatcompletions-openai-compatible-chat-completions-api) accepts schema requests. The client requests no prompt caching. |
| `ollama` | An exact local `name:tag`, not `latest` or a cloud model | [Disable Ollama cloud at the runtime](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features) and verify the runtime's own disabled status. A loopback Ollama server can otherwise route to cloud. This slice accepts only short, unqualified local names and uses its [Chat Completions compatibility API](https://docs.ollama.com/api/openai-compatibility). |
| `lm_studio` | A simple identifier of the already loaded model | Use a [short model identifier](https://lmstudio.ai/docs/cli/local-models/load#flags), disable [JIT loading](https://lmstudio.ai/docs/developer/core/headless#just-in-time-jit-model-loading-for-rest-endpoints), and choose a model that supports [structured output](https://lmstudio.ai/docs/developer/openai-compat/structured-output). |
| `mlx_lm` (experimental) | `default_model` only | Use an isolated standard `mlx_lm.server` with a pinned already loaded local `--model` and no external downloads. [MLX-LM v0.32.2](https://github.com/ml-explore/mlx-lm/blob/v0.32.2/mlx_lm/server.py) maps this alias to its startup model. The connector requires the same reported alias in the reply, not verified model identity. No schema enforcement is assumed; responses must still pass strict client validation. |

An example replacement, after independently confirming the runtime:

```yaml
ollama:
  endpoint: "http://127.0.0.1:11434"
  model: "your-local-name:reviewed-tag"
  confirm_isolated_runtime: true
```

All profiles use the same fixed, non-streaming Chat Completions route and send
only the registered event type, category and severity. They never send
logs, addresses, evidence IDs, timestamps or identities. One worker samples
at most one event every ten seconds, with one pending slot, a five-second
request limit, a 64-token generation limit request, and an 8 KiB reply cap.
The local runtime must also enforce its own model, compute and retention
policies. The connector does not use chat history or tools. It only sends
cache and thinking controls where documented, and does not assume the
runtime disables retention or reasoning. Ollama documents that some thinking
models use a different level or default even when asked for `none`.

Engine logs show "configured; runtime not probed" until an eligible signal is
sampled. Successful exchanges show only a fixed review focus and canonical
signal type. Failures record a fixed reason while detection continues. Nothing
enters the alert or enforcement pipeline. This is sampled guidance, not
coverage for each event. Capacity drops do not drop the underlying event.

A documented API contract is not proof that a model template works. Before
production use, verify the exact already-installed isolated runtime and model
with a benign synthetic event, including wrong model, refusal and offline
behavior. A returned model ID is the runtime's reported label, not an identity
attestation or proof of isolation. In particular, do not treat an MLX-LM
alias echo as a verified model receipt. OpenRouter is not part of this
loopback configuration.

## Verification limits

The examples are configuration starting points, not a compatibility guarantee.
Verify the runtime and model yourself in an isolated environment before
enabling advisory analysis. Creating or validating the config does not start a runtime, contact a model,
or confirm a working connection.

## Ask a second opinion on chat messages

The LLM Firewall reads every chat message with its own rules and a small
built-in classifier. In 0.7.2, you can also connect a larger model
for the messages that the classifier finds unclear. This is off by default.

Before you turn it on, know what it does:

- **It can answer more questions**, and refuse a chat if you choose so. Topics,
  harm and whether sources support an answer are off by default. See
  [Check a chat](chat-check.md#questions-to-your-model).
- **It shares message text.** One request holds at most 3,000 bytes of one
  message. Known key formats, passwords, email addresses and long numbers are
  masked first. The masks cannot find every secret or name.
- **It asks about few messages.** A message is sent only if the built-in checks
  raised nothing above low severity and the classifier score is just under its
  limit.
- **It only adds a warning.** If the model answers "attack", 1-SEC raises a
  medium alert with `assessment_basis: second_opinion_only`. Any other answer
  changes nothing. The alert never leads to a block and does not repeat the
  message.
- **It comes later.** The message has already been judged and passed on when the
  answer arrives. Allow a few seconds.
- **It can be wrong.** A message can also try to talk the model round. The
  built-in checks do not depend on it.

One command connects a model. It says what text goes where, asks for your yes, tries
the model with two made-up sentences, and only then writes the setting:

```sh
1sec ai connect ollama qwen3:8b
1sec ai connect openrouter maker/model --key-file /etc/1sec/chat.key
```

- **ollama** is a model on this computer, so the text stays there. Without a name it
  takes the only model you have, or lists them. A name that ends in `latest` is
  refused, because another model can take it later. The command says how to give the
  model a fixed name.
- **openrouter** is a service on the Internet. The text goes to OpenRouter and to one
  provider, by default the cheapest one that OpenRouter lists as keeping no text, and
  each question costs money. With your yes you confirm that the key or the account
  allows [only such providers](openrouter-systemd.md). The key needs its own spending limit that does not reset. Put it
  [into a file](#keep-the-key-of-a-cloud-model-in-a-file), never into the command.
- A model that gives a wrong answer to one of the two sentences is not connected.
- Restart 1-SEC afterwards. `1sec ai` shows what is connected, and
  `1sec ai disconnect` takes it back.

The command writes these `llm_firewall` settings. For another program than Ollama, write
them yourself with the [runtime selectors](#runtime-selectors) above:

```yaml
modules:
  llm_firewall:
    enabled: true
    settings:
      second_opinion:
        confirm_message_text_shared: true
        max_per_hour: 120
        ollama:
          endpoint: "http://127.0.0.1:11434"
          model: "your-local-name:reviewed-tag"
          confirm_isolated_runtime: true
```

For a hosted model, an `openrouter` block takes the place of the `ollama` block, and
`key_file` names the file with the key. See [the OpenRouter guide](openrouter-systemd.md#use-openrouter-for-a-second-opinion)
for its settings and its separate key. Direct provider keys are not supported
for this purpose.

`max_per_hour` accepts 1 to 10,000 and defaults to 120. One conversation or
address can use a quarter of it. When the limit is reached, or more than 64
messages wait, 1-SEC skips the second opinion and logs a warning once an hour.
The engine also logs when the model answers for the first time in an hour and
when it cannot be reached. A repeated message is asked about once.

[What it added in our tests](security-updates/2026-12-31-v0.7.2-defense-checks.md#a-second-opinion-from-your-own-model)
with one open model is in the checks record.

Check the settings with `1sec config --validate --explain-ai`. This does not
contact the model. A wrong setting turns the second opinion off at startup. The
built-in checks continue.

## Ask a model what an alert means

`1sec alerts explain <alert-id>` asks the AI model that you connected about one
alert. The answer says in plain words what happened, whether it looks real or
harmless, why, and what to look at next. New in 0.7.2 and off by
default.

- **You start it.** Nothing is sent until a person runs the command, or calls
  `POST /api/v1/alerts/<id>/explain` with a write key. A named operator needs the
  permission to work on alerts.
- **It is an opinion.** Nobody checked the answer, and a model can be wrong. The
  output says so and always shows the severity that 1-SEC gave.
- **It changes nothing.** The answer cannot close an alert, block an address or
  run a command. 1-SEC only prints it.

### Turn it on

```yaml
modules:
  ai_analysis_engine:
    enabled: true
    settings:
      alert_explain:
        confirm_alert_details_shared_local: true
        max_per_hour: 20
        timeout_seconds: 120
        ollama:
          endpoint: "http://127.0.0.1:11434"
          model: "your-local-name:reviewed-tag"
          confirm_isolated_runtime: true
```

Check the file with `1sec config --validate --explain-ai`, then restart 1-SEC.
A changed setting works only after a restart.

| Setting | Meaning |
| --- | --- |
| `confirm_alert_details_shared_local` | You agree that alert details go to a model on this computer. Default `false`. |
| `confirm_alert_details_shared_cloud` | You agree that they go to a cloud model. Default `false`. One does not include the other. |
| `max_per_hour` | 1 to 1,000, default 20. A restart starts the hour again. |
| `timeout_seconds` | 10 to 600, default 120. A computer without a graphics card can need 300 or more. |
| `llama_cpp`, `ollama`, `lm_studio` or `mlx_lm` | One model on this computer, as under [runtime selectors](#runtime-selectors). |
| `openrouter` | One model at OpenRouter. See [its guide](openrouter-systemd.md#use-openrouter-to-explain-alerts). |
| `direct` | One model at OpenAI, Anthropic, Google or DeepSeek. See [its guide](direct-advisory-systemd.md#explain-alerts-with-a-direct-provider). |
| `key_file` | Full path of a file with the key for `openrouter` or `direct`. See [the next part](#keep-the-key-of-a-cloud-model-in-a-file). |

Choose at most one connection. Without one, 1-SEC uses the single local model that
the AI Analysis Engine already has. It never takes a cloud key that you gave for
another purpose.

Local and cloud models work on Linux, macOS, Windows and in Docker. A cloud model
needs a key: from the systemd service on Linux, or from a file on any system.

Use a model with at least 3 billion parameters and a context of 8,192 tokens if you can.
With less than 4,096 tokens the runtime may cut the question without telling.

### Keep the key of a cloud model in a file

The key never stands in the settings or in an environment variable. Put it alone into
a file, and name the file:

```yaml
      alert_explain:
        confirm_alert_details_shared_cloud: true
        key_file: "/etc/1sec/model.key"
        direct:
          provider: anthropic
          model: claude-haiku-5-5
          approved_total_attempts: 200
          confirm_retention_and_price_reviewed: true
```

1-SEC reads the file before each question and sends nothing if anybody else could read
it. Only the account that runs 1-SEC and administrators may own it, read it or change
it. A link is refused too. Close the file before you paste the key.

Linux and macOS, when 1-SEC runs as root (otherwise give the file to its account with
`chown`):

```sh
sudo install -m 600 /dev/null /etc/1sec/model.key
sudo nano /etc/1sec/model.key
```

Windows, in a PowerShell for administrators, when 1-SEC runs as a service:

```powershell
New-Item C:\ProgramData\1SEC\model.key
icacls C:\ProgramData\1SEC\model.key /inheritance:r /grant:r "*S-1-5-18:R" "*S-1-5-32-544:F"
icacls C:\ProgramData\1SEC\model.key /setowner "*S-1-5-32-544"
notepad C:\ProgramData\1SEC\model.key
```

Docker and Podman: give the file as a secret of the container and use
`key_file: /run/secrets/model_key`. In the image, 1-SEC runs as user 1000, and this user
must be able to read the file. Inside a container, 1-SEC accepts a secret that every
program of the container can read, because it is the only one. Keep the file on the
host closed.

```sh
docker run -v /srv/1sec/model.key:/run/secrets/model_key:ro ...
```

- Make a key for this purpose alone, with a spending limit at the provider.
- For `direct`, 1-SEC counts the questions in a file in `bus.data_dir` and stops at
  `approved_total_attempts`, also after a restart.
- `openrouter` also needs the nine values from a settings session, which runs only on
  Linux with systemd. On other systems `direct` is the simple way.
- On macOS, 1-SEC reads the owner and mode of the file, not its access list (`ls -le`).
- This works for `alerts explain`, `incidents explain`, `ask` and the
  [second opinion](#ask-a-second-opinion-on-chat-messages). The other uses of a cloud
  model still need the systemd service on Linux.
- Tried on Linux, macOS, Windows and in Docker with a server that stands in for the
  provider, not with a real account.

### See what would be sent

```sh
1sec alerts explain <alert-id> --show-prompt
```

This prints the address, the evidence, the placeholders and the exact body of the
request. It sends nothing and works before you agree to share.

The evidence is at most 6,000 bytes:

- the alert, with up to 24 of its facts
- up to 4 alerts that belong to the same attack chain
- up to 8 earlier alerts of the last 7 days about the same user, address or
  program. Repeats count as one.

What does not fit is counted in the output. The original event is not included,
only what the alert says about it.

Before sending, 1-SEC removes the secrets that it recognizes: values from your
settings, known key formats, passwords and credentials in commands. Session IDs
are always left out. For a cloud model it also replaces these with placeholders such
as `USER_1`, and puts the real names back on your computer:

- names of users, computers, devices, shares, mailboxes, clusters and other
  resources that the event gave in a field of its own, wherever the alert repeats
  them
- addresses, mail addresses, web addresses, account numbers, `\\computer` and
  `DOMAIN\user`
- the user part of a path

These stay as they are: names of programs, services, packages, models, tools and
groups, file and folder names, the names of built-in accounts such as `root`, and
ordinary words such as `backup` when a resource has that name. A name that stands only inside
other text, such as a command, a file name or a message, can also get through. So
can an unusual secret. Look at `--show-prompt` before you agree.

### Ask about a whole incident

`1sec incidents explain <incident-id>` asks the same model about an
[incident](connect-your-systems.md#follow-an-attack-chain-as-one-incident): what
happened in order, whether it looks like one attack, and what to look at next. It
uses the same settings, consent and hourly limit, and hides the same names. A program
can call `POST /api/v1/incidents/<id>/explain`.

The model gets what 1-SEC knows about the incident, then its alerts: the attack chain,
then the worst and newest ones, as many as fit into 6,000 bytes. It does not get the
facts of each alert; ask about one alert for those. The output says how many alerts
did not fit. If some did not fit, 1-SEC does not pass on the answer "likely harmless".

When the alert list no longer has an alert, only the short copy in the incident is
left. 1-SEC cannot tell which names stand in it, so a cloud model does not get its
title.

### Planted text

An attacker can write orders into a file name or a command, so that the model calls
the attack harmless. 1-SEC tells the model that the evidence is data. It also leaves
out text that reads like an order to an AI or like a claim that all is well, and
counts it. With such text in the evidence, 1-SEC does not pass on the answer "likely
harmless" and says "not enough data". No filter finds every such text, so check the
evidence yourself before you close an alert.

### When there is no answer

The answer must have a fixed form. Reasons that name evidence which does not exist
are left out and counted. Links, markup and control characters are removed. If the
form is wrong, or no reason is left, you get "No usable answer" and exit code 1.
The same happens if the model cannot be reached, is too slow, or a limit is reached.
`--json` gives the same facts for a program.

`GET /api/v1/status` counts questions, answers and refusals under `alert_explain`.
The log of the engine holds the alert ID, the kind of connection and the result, but
not the question or the answer.

## Search with a question in your own words

`1sec ask "<question>"` lets the connected model turn a question into a search.
It uses the same settings, the same consent and the same hourly limit as
`alert_explain` above.

```sh
1sec ask "which sign-ins failed since yesterday?"
1sec ask "serious alerts about 192.0.2.7 in the last 7 days"
```

1. 1-SEC sends the question, the time, and the names of modules, alert types and
   event types. It sends no alert and no event.
2. The model answers with a filter: where to look, since when, and which address,
   user, type or text. 1-SEC checks each value. It refuses a type or module that
   does not exist, and a wrong time or address.
3. 1-SEC prints the filter as "Understood as", searches with your own key, and
   shows what it found. The model does not see the result.

Read the line "Understood as". A model can misread a question, and then the answer
is right for another question. For a search that must be exact, use
`1sec events search` or `1sec alerts`.

For a cloud model, 1-SEC replaces addresses, and the names of users and computers
that it has seen in an alert. Any other name goes out as you typed it. Put it in
double quotes to hide it. In PowerShell and most shells, put the whole question in
single quotes then: `1sec ask 'what did "project falcon" start today?'`. A question
with a password or a key in it is not sent.

`--show-prompt` prints what would be sent, and sends nothing. Programs can use
`POST /api/v1/ask` with `{"question": "..."}`. It returns the filter and does not
search. It needs the permission to work on alerts.
