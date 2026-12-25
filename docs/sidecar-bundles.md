# Run 1-SEC with Rust scanning

Choose the `1sec-with-rust` archive for your operating system and processor from the [v0.6.9 release](https://github.com/simpleending/1-sec/releases/tag/v0.6.9). [Verify the download](#verify-the-download), then extract it into its own directory and start the engine from that directory.

This is the recommended website download. The standalone archive remains available for deployments that want only the main executable. Both contain all 16 Go modules; optional provider-based AI analysis still needs its own API key.

```bash
./1sec up
```

On Windows, use `.\1sec.exe up` in PowerShell. It protects without setup. To read sign-ins and block addresses it needs administrator rights: use `sudo ./1sec up` on Linux, or open PowerShell with "Run as administrator". Add `--watch-only` to only get warnings.

The bundle includes `1sec` and `1sec-engine` with their Windows extensions where applicable. The included configuration enables Rust. The main engine starts the adjacent scanner, supplies the private broker credential, and receives its match results. The scanner processes supplied telemetry. Native packet capture requires a separate build with packet-capture support.

For an upgrade, preserve your existing configuration and private data. Place the matching executables together and set `rust_engine.enabled: true` in your existing config.

## What Rust adds

The scanner normalizes selected event content, matches its own pattern set and returns findings through the embedded broker. It supplements the Go detectors; it does not move their work out of the Go process or provide a synchronous pre-execution gate. The current matcher uses complete RegexSet candidate selection. The `aho_corasick_prefilter` configuration name is retained for compatibility, not a description of the current algorithm.

There is additional CPU, memory, broker traffic and process-management cost. Coverage overlaps with Go and depends on the supplied fields. No measured comparative accuracy or end-to-end speed improvement is claimed. For capacity planning, benchmark representative benign and malicious telemetry on your intended hardware with and without Rust, including latency, sustained throughput, backlog, memory and false-positive rates. Portable bundles exclude native packet capture and do not add automatic cloud, device or model inventory.

## Verify the download

Download `sidecar-bundle-checksums.txt` and `sidecar-bundle-checksums.txt.sigstore.json` from the same release. Verify the manifest's signature with Cosign.

```bash
cosign verify-blob \
  --bundle sidecar-bundle-checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/simpleending/1-SEC/.github/workflows/release.yml@refs/tags/v0.6.5" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sidecar-bundle-checksums.txt
```

The verification example above is historical and pins v0.6.5; for v0.6.9 use the publisher identity and signed manifest from the v0.6.9 release. Match the capitalization of the repository in the certificate exactly. For example, v0.5.4 used `https://github.com/simpleending/1-sec/.github/workflows/release.yml@refs/tags/v0.5.4`. The bundles added to v0.4.33 used `https://github.com/simpleending/1-sec/.github/workflows/publish-sidecar-bundles.yml@refs/heads/main`. Use the verification instructions for the exact release you selected.

Compute the SHA-256 hash of the downloaded archive and compare it to the corresponding line in the verified manifest. Use `sha256sum <archive>` on Linux, `shasum -a 256 <archive>` on macOS, or `Get-FileHash <archive> -Algorithm SHA256` in PowerShell.
