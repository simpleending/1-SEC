# Optional explanations for enrolled inventory findings

The engine matches assets against supplied advisory snapshots locally. It displays applicability, installed and fixed versions, uncertainty, vendor guidance and review state without a model. An operator can optionally ask a single approved provider to select the most relevant part of that evidence to read. This lookup **does not** decide whether a component is affected, invent fixes, silently send inventory, or take action. It is off by default.

## Use from the terminal

1. Read the current evidence: `1sec dashboard --exposure --once --full`. Note the finding ID and revision; both identify exactly what you reviewed.
2. Preview the authorized route: `1sec exposure --explain <id> --revision <revision>`. This checks the local engine only. It does not contact a provider or consume model credit.
3. Only if you agree to send the six public advisory fields, repeat step 2 with `--allow-public-facts --provider <displayed-provider> --model <displayed-model>`. The engine checks the named operator, route, quota and evidence again. It will not select another vendor if the chosen route fails. A stale finding or provider epoch must be reviewed again; do not retry automatically.

The display uses closed, locally written guidance rather than rendering arbitrary model-supplied Markdown or terminal controls. Local references remain on the engine; no automatic change is made to a finding or machine. The public-only payload is published advisory severity, whether a fix is listed, a mitigation is listed, the publisher reports no fix, the notice is withdrawn, and the publisher marks the advisory as disputed or under investigation. Device-specific observations do not change these six fields.

## Where to enable it

Optional provider explanations run on the enrolled engine and are available from the terminal. The paid fleet website receives only opted-in coverage counts. The engine's AI analysis module, named operators and inventory must be configured. Add the following to **the existing** inventory configuration rather than replacing its assets or feed definitions. Select an enrolled tenant, named operators who already have read and alerts.triage privileges, and only feeds whose contents are published vendor/distributor records. The public-feed list is the operator’s trust declaration, not proof of publisher provenance. The engine checks the configured vendor/distributor authority; it cannot tell whether a locally imported snapshot is genuinely public. Verify the source before import. Never add internal notes or private statements to an approved public feed. Aggregator and exploited-catalog feeds are ineligible even if named.

```yaml
exposure:
  # Keep the enrolled tenant, assets and feeds already configured here.
  exposure_explain:
    tenant: example-team
    public_feeds: [vendor]
    operators: [analyst-one]
    provider: gemini
    model: gemini-4-hydrogen
    approved_total_attempts: 20
    confirm_public_facts_only: true
    confirm_spend_and_retention_reviewed: true
    confirm_dedicated_provider_cap: true
```

Choose one purpose-specific provider. Direct model names below are the supported **source profiles**, not a claim that any account currently has model access. The adapter verifies model availability/identity on each uncached call; missing permissions or changed response metadata disable the answer, not the normal finding.

| Configuration | Required model or route | Dedicated credential slot loaded into the engine service |
|---|---|---|
| openai | gpt-6-luna | 1sec-direct-openai-exposure_explain |
| anthropic (Claude) | claude-haiku-5-5 | 1sec-direct-anthropic-exposure_explain |
| gemini | gemini-4-hydrogen | 1sec-direct-gemini-exposure_explain |
| deepseek | deepseek-flash; also set confirm_rolling_model_alias: true | 1sec-direct-deepseek-exposure_explain |
| openrouter | One approved catalog model and one backend; see below. | openrouter-exposure-explain |

Use a separately provisioned provider credential with a reviewed spending limit and data-handling terms, supplied with the existing non-root Linux systemd service credential mechanism and its owner-only state directory. An API key alone is not consent. The engine will not exchange triage, deep-analysis or unscoped router credentials for explanation authority. No credential is configured on a browser request, put into the YAML, or shown on the dashboard. Non-Linux installations and unmanaged shells have no external route; the local evidence remains available. A selected local-only AI backend is not replaced with an external one. This feature does not implement local-model inference or the hosted alert product's separate Gemini Flash-Lite alias.

For OpenRouter, replace the direct-only model and confirm_dedicated_provider_cap keys with a route map holding exactly model, provider_name, provider_slug, key_limit_micros, prompt_micros_per_million, completion_micros_per_million, request_micros, confirm_external_advisory and confirm_zdr_only_policy_reviewed. Review the exact public catalog selection, fresh pricing and provider ZDR configuration first. The adapter requires a non-resetting capped key and checks its remaining allowance. It disallows free/auto aliases, other endpoints, fallback and unreviewed retention. Unit prices and caps use the same integer micro-dollar units as the engine’s existing OpenRouter settings.

Restart the engine to activate or remove configuration; settings reload does not partially replace runtime policy. Remove the explanation grant or dedicated credential to disable future requests. Revoking a named operator is checked immediately before dispatch and again before displaying the answer. An already-dispatched request cannot be recalled. The service-owned durable allowance is **total attempts**, not a per-user allowance or guarantee of price; timeouts and rejected replies still consume dispatched attempts. The route permits at most one uncached lookup at a time, at least five seconds between starts, with an eight-second outer deadline. A recent successful closed result on identical public facts may be reused for up to a minute; applicability and access are rechecked for every finding. No retry through a different provider occurs.

## Operator experience

The terminal dashboard displays local evidence without sending anything. To request optional help, use the two-step CLI flow above. Previewing the route makes no model call. Dispatch requires the reviewed provider and model, matching finding revision and configuration epoch, a named operator and an approved feed. Evidence changes or a revoked role can invalidate the result even after dispatch. The paid fleet dashboard receives opted-in aggregate counts; it is not a way to send a local finding to a provider.

| Purpose | Provider availability | What remains authoritative |
|---|---|---|
| Local exposure match and operator review | No provider or credential required | The enrolled inventory and admitted advisory evidence determine applicability, fix and uncertainty. |
| Optional exposure explanation | Exactly one of the five configured routes above; no automatic fallback or local-model implementation | A provider chooses one of five review prompts. Local code validates the choice against both the advisory and the finding, writes the guidance, and supplies citations. |
| Scoped engine triage and deep analysis | Per purpose: one [managed direct route](direct-advisory-systemd.md), configured OpenRouter route or [isolated local runtime](local-advisory.md); distinct credentials, availability and limits | Triage receives a bounded fact about a recognized event; deep review groups distinct recent facts. Neither selection authorizes exposure explanation. |
| Hosted alert assistance | Separately configured hosted service; no exposure key, budget or consent is inherited | Do not infer model support or consent to send private telemetry from an enabled exposure route. |

The wire input is six values taken solely from a separately admitted public record: published severity, whether a fix or mitigation is published, whether the publisher reports no fix, withdrawal, and dispute. No asset identity, finding ID, local version or applicability, package name, user text, advisory prose, source URL, or tenant metadata is serialized. Different assets referencing the same record generate the same inference request bytes. Provider credentials are only used in authentication headers for the authorized provider origin. Providers necessarily see ordinary connection metadata.

The response accepts one of five allowed choices. The local CLI renders the selected, fixed advice and authorized vendor references as legible terminal text. The engine checks the choice against both the public facts and the *local* finding after the request. No model-generated Markdown, HTML, commands, URLs or invented citations are rendered. The source labels refer to authorized local records, not remote links. At most eight labels are retained. A successful result always includes the specific vendor or distribution record whose public facts were used, even when other feeds appear first. Outage, missing feed/credential, unknown result, and missing guidance do not change the underlying evidence or operator decisions.

## Verification scope

The private tests exercise all five real wire adapters using in-memory fake transports, synthetic enrolled assets, the local engine HTTP handler and terminal operator workflows. No real provider egress, cost, hosted asset data, account or distribution package is involved. An explicitly authorized operator deployment with live provider configuration is a separate validation step; passing these tests is not evidence of real account access or service availability.
