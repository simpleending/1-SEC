# Reading rollback and delivery evidence

Private candidate review, 20 December 2026. This guide covers operator behavior under local test. It makes no release claim.

## Rollback client migration

An earlier IP rollback route could return HTTP 200 and `rollback=completed` without checking the command result. It also changed the original action status to `SKIPPED`. Clients relying on either signal need an explicit update. The existing endpoint, method, permissions, record ID, action and target remain in place. An independent check of the affected resource is still required.

For `POST /api/v1/enforce/rollback/{id}`, read the response body even for an error. The receipt has its own ID and a matching `record_id`. Compare both with the retained action. Check `receipt.attempt`, `receipt.effect` and the timestamps separately. The top-level `rollback` reports the effect. The action status describes the original operation.

| HTTP result | Evidence | What to do |
| --- | --- | --- |
| 202 | The command returned. The requested effect is still unknown. | Preserve the receipt and verify the resource separately. No background verification job is scheduled. |
| 500 with a failed receipt | The command reported an error. Partial effects are possible. | Preserve the receipt, stop retries and reconcile the affected resource. |
| 409 with an existing receipt | The same retained record already has an attempt. It may still be in progress. | Compare the receipt ID. Read history to check for a later result. A second command did not run. |
| Missing or inconsistent receipt, lost response, old 200 or an absent record | Insufficient evidence | Treat the effect as unknown. Consult the original system and the audit trail. |

Method, permission and eligibility checks still apply. A 400 or 404 cannot establish external state. Do not automatically retry this POST, including after a timeout or a 5xx. See [HTTP semantics, sections 9.2.2 and 15](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2).

Use `1sec enforce history --format json` or `GET /api/v1/enforce/history` for the full retained receipt. The table, terminal dashboard and embedded Action history view show separate attempt and effect labels. Original rows without receipts remain readable. The JSON response adds the optional `rollback` object on history rows. The POST uses `receipt` for that object. Existing action status totals keep counting the original decision. Preserve evidence separately before memory eviction or restart. A request audit result describes HTTP handling. A command acknowledgement describes the dispatcher. Neither proves access or service restoration. The remote command remains IP-only and subject to its existing restrictions.

## Interpreting the terminal

The routing count is the number submitted to the module registry. It includes unmatched inputs. Review the separate skipped, dropped and per-module error values. A broker storage confirmation cannot prove downstream delivery. Missing measurements show as unknown and a failed refresh breaks the observation window. Queue age is in seconds and the epoch is in milliseconds. The display uses binary byte units. Archive counters measure committed logical bytes before compression. Rotation counts are attempts, including a close that returns an error. Check the write-failure counter and compare with an independent retained copy.

The local event-to-alert path preserves one triggering event ID. An alert built immediately from an in-process derived event can also show the UUID and creation time of its parent in `parent_event_id` and `parent_event_timestamp`. For a parsed NGINX request or response the reported clock remains separate from event creation and alert creation. The parent link is a local snapshot. It does not traverse a broker decode or establish a chain for reconstructed, aggregated or non-UUID inputs. Timing data confers no authority to respond.

## External advisory checks

Direct provider settings use explicit selection and a metadata check. A listed model confirms neither inference nor future availability. The local selectors still require consent, approved credentials and applicable limits. Advisory outcomes cannot authorize a response. No advisory activation is part of the rehearsal.

A 401 indicates rejected authentication. A 403 can reflect permissions or policy. A 402 indicates a billing requirement. A 429 can reflect rate, quota or spending limits. A temporary service failure needs a later review. Keep raw provider text private, avoid automatic fallback and never infer success solely from HTTP 200. Consult the [OpenAI](https://developers.openai.com/api/docs/guides/error-codes), [Anthropic](https://platform.claude.com/docs/en/api/errors), [Gemini](https://ai.google.dev/gemini-api/docs/troubleshooting), [DeepSeek](https://api-docs.deepseek.com/quick_start/error_codes/) and [OpenRouter](https://openrouter.ai/docs/api_reference/errors-and-debugging) error guides.

OpenRouter's [free router](https://openrouter.ai/docs/guides/routing/routers/free-router) chooses among eligible models. This client continues to exclude routers and `:free` variants. A synthetic exact route priced at zero can satisfy metadata checks only with a specific provider endpoint, the required parameters, acceptable retention settings and current price evidence. Even then, the account cap, minimum reservation and explicit reviews remain required. See [provider routing](https://openrouter.ai/docs/guides/routing/provider-selection) and [structured outputs](https://openrouter.ai/docs/guides/features/structured-outputs). No provider availability, model revision, price or real-world free inference was verified.
