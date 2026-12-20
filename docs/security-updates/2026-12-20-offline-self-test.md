# Check the 1-SEC executable offline

20 December 2026 • 0.6.0 candidate

Run this check after installing or replacing an executable. Use a build obtained through your trusted distribution channel. Verify its origin separately before running it.

```sh
1sec self-test
1sec self-test --json
```

The command starts and stops the built-in modules with fixed offline settings. It sends one informational notice through the local router to a test receiver and confirms that the in-memory alert refers to the same input. The notice is observation-only. The command exits with a nonzero status if initialization, shutdown or local delivery fails.

The check reads no profile, API key or service configuration. It starts no live collector, message broker or file monitor, contacts no AI provider and cannot run an enforcement action. The optional AI module uses its local correlation path. The sample alert stays in memory. It never reaches your dashboard.

## Reading a result

A successful JSON result looks like this.

```json
{"scope":"offline","modules_started":16,"passed":true}
```

`modules_started` counts the built-in modules after a complete startup. A failed check reports a coarse `failed_check` stage and returns a nonzero exit code. Check the executable version, package origin and platform if startup fails. Keep the previous verified package available while investigating.

An offline pass does not establish that a running installation receives logs, that responses work, that a detector will recognize a particular incident or that the executable is authentic. Use `1sec doctor` for live installation checks and `1sec dashboard --once` for recent status. Check your collectors and notification paths independently before relying on them.

## Other changes in this candidate

- A log reader waits for the next complete record when it starts midway through a line. Windows readers allow normal rename rotation. Rapid copy-and-truncate cycles can still leave gaps.
- The optional Rust consumer waits for available processing capacity before requesting more work. Jobs that exceed an acknowledgement deadline can still be redelivered.
- Unusable audio produces an informational coverage notice. Always verify a sensitive request using an independent contact method.
- A migration inventory separates missing counts from zero and shows percentages only when the totals are coherent. The report describes the source inventory.
- Network notices distinguish address scope, configured lists and local scores. A special-use address alone produces an observation-only notice. Configured list matches and local scores keep their existing handling.

For background, see [GitHub’s guidance on release integrity](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) and [ASD’s guidance on controlled testing environments](https://www.cyber.gov.au/publication/securing-ai-testing-environments).
