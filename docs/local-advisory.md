# Local AI advisory

This is an optional review aid. It does not detect a confirmed compromise,
change rule results or severities, create security alerts, notify webhooks,
or take containment actions. Keep rule-based protections enabled.

## Review AI sharing

In 0.7.2 development, run `1sec config --validate --explain-ai` to see the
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
