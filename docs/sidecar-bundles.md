# Run 1-SEC with Rust scanning

Choose the `1sec-with-rust` archive for your operating system and processor from the [published release list](https://github.com/simpleending/1-SEC/releases). Check that the tag, archive name and signed manifest all identify the same version. [Verify the download](#verify-the-download), then extract it into its own directory and start the engine from that directory.

This is the recommended two-executable download. The [standalone package](standalone-package.md) has one engine executable. Both include the same 16 built-ins. Optional provider-based analysis needs separate configuration.

```bash
./1sec up
```

On Windows, use `.\1sec.exe up` in PowerShell. The bundle includes 16 built-in modules and a separate Rust program. Its presence alone cannot establish that a check ran or that an action was stopped. To read sign-ins and block addresses it needs administrator rights: use `sudo ./1sec up` on Linux, or open PowerShell with "Run as administrator". Add `--watch-only` to only get warnings.

The bundle includes `1sec` and `1sec-engine` with their Windows extensions where applicable. The included configuration enables Rust. The main engine starts the adjacent scanner, supplies the private broker credential, and receives its match results. The scanner processes supplied telemetry. Native packet capture requires a separate build with packet-capture support.

For an upgrade, preserve your existing configuration and private data. Place the matching executables together and set `rust_engine.enabled: true` in your existing config.

## Interpreting status

The Fleet flag reflects the last report. For the status command and its output options, see `1sec help rust`. A configuration flag, a running program and a confirmed outcome answer different questions.

### Read the Rust status line

The 0.7.2 terminal overview fits the Rust state on the existing module row. On the smallest screens, **On** introduces the enabled module count and **Enabled ?** means the count is unknown. The Rust label describes the optional component separately.

| Rust label | What the engine reported |
|---|---|
| Reported running | The sidecar was running at the time of the reply. |
| Configured, not running | The configuration enables the sidecar, but the engine reports it is not running. Narrow views shorten this to **not running**. |
| Disabled | The engine reported the component as disabled. |
| Unknown | The reply omitted the component state or supplied an unrecognized value. |

The `1sec rust` table reads its own reply. **Status** and **Enabled** are separate. A stopped process can still be configured. A missing or mistyped enabled flag reads **unknown**. If the reply reports a running component with a false enabled flag, or a disabled component with a true flag, the table calls out **conflicting fields**. Check the source and time of that reply before drawing conclusions. The raw JSON output is unchanged.

A running sidecar alone cannot establish that an input arrived or that a check succeeded. The [saved Runtime Watcher report](module-status-meaning.md#read-a-saved-modules-reply) describes a separate process monitor and Linux notification source.

## What Rust adds

The scanner normalizes selected event content, matches its own pattern set and returns findings through the embedded broker. It supplements the Go detectors; it does not move their work out of the Go process or provide a synchronous pre-execution gate. The current matcher uses complete RegexSet candidate selection. The `aho_corasick_prefilter` configuration name is retained for compatibility, not a description of the current algorithm.

There is additional CPU, memory, broker traffic and process-management cost. Coverage overlaps with Go and depends on the supplied fields. No measured comparative accuracy or end-to-end speed improvement is claimed. For capacity planning, benchmark representative benign and malicious telemetry on your intended hardware with and without Rust, including latency, sustained throughput, backlog, memory and false-positive rates. Portable bundles exclude native packet capture and do not add automatic cloud, device or model inventory.

## Verify the download

Download `sidecar-bundle-checksums.txt` and `sidecar-bundle-checksums.txt.sigstore.json` from the same release. Verify the manifest's signature with Cosign. Follow the [archive instructions](https://1-sec.dev/docs/agents.md) only when their release tag matches the package you selected. Stop if you cannot establish the correct version or verification fails.

<details>
<summary>Historical example for v0.6.5 only</summary>


```bash
cosign verify-blob \
  --bundle sidecar-bundle-checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/simpleending/1-SEC/.github/workflows/release.yml@refs/tags/v0.6.5" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sidecar-bundle-checksums.txt
```

The example above applies only to v0.6.5. For [v0.6.9](https://github.com/simpleending/1-sec/releases/tag/v0.6.9), use the publisher identity and signed manifest for v0.6.9. Neither example verifies a v0.7.0 download. Match the capitalization of the repository in the certificate exactly. For example, v0.5.4 used `https://github.com/simpleending/1-sec/.github/workflows/release.yml@refs/tags/v0.5.4`. The bundles added to v0.4.33 used `https://github.com/simpleending/1-sec/.github/workflows/publish-sidecar-bundles.yml@refs/heads/main`. Use the verification instructions for the exact release you selected.

</details>

Compute the SHA-256 hash of the downloaded archive and compare it to the corresponding line in the verified manifest. Use `sha256sum <archive>` on Linux, `shasum -a 256 <archive>` on macOS, or `Get-FileHash <archive> -Algorithm SHA256` in PowerShell.
