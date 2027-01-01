# What the standalone package needs

The standalone download is one engine executable. It includes all 16 built-in modules and an embedded message broker. With the supplied configuration it doesn't start or require another program.

This page describes the source and packaging recipe. It isn't a test result for a download. Use the [release procedure](release-draft-verification.md) for that.

## Packages

| Target | Archive | Engine | Build recipe |
| --- | --- | --- | --- |
| windows/amd64 | `.zip` | `1sec.exe` | `CGO_ENABLED=0` |
| windows/arm64 | `.zip` | `1sec.exe` | `CGO_ENABLED=0` |
| darwin/amd64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |
| darwin/arm64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |
| linux/amd64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |
| linux/arm64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |

The executable still uses facilities supplied by the operating system. "No external runtime" means no separate language runtime, database, broker, container, model or 1-SEC helper.

## Included modules

`network_guardian`, `api_fortress`, `iot_shield`, `injection_shield`, `supply_chain`, `ransomware`, `auth_fortress`, `deepfake_shield`, `identity_monitor`, `llm_firewall`, `ai_containment`, `data_poisoning`, `quantum_crypto`, `runtime_watcher`, `cloud_posture`, `ai_analysis_engine`

An included module still needs relevant input. See [what each module reads and its limits](quality/module-acceptance.md).

## Optional programs and services

Leaving these out doesn't remove a built-in module. Each setting below is off in the supplied configuration, except enforcement, which is on in dry-run mode. As long as you have not changed that file, plain `1sec up` uses its built-in protection instead.

| Feature | Setting | What it adds |
| --- | --- | --- |
| Rust scanner | `rust_engine.enabled` | The separate `1sec-engine` program; see [the Rust bundle](sidecar-bundles.md) |
| Live response | `enforcement.dry_run` | Operating-system tools or commands chosen by the operator, and the permissions they need |
| Hosted reporting | `cloud.enabled` | A network connection and a Fleet account |
| Log collectors | `collectors.enabled` | Read access to the selected sources |
| Token Vault | `token_vault.enabled` | An external identity tenant |
| Docker deployment | `1sec docker` | Docker with Compose |
| Sign-ins from the systemd journal | `collectors.sources` | `journalctl`, which comes with systemd |
| Settings of this computer | `host_check` or `1sec check --host` | Read-only tools of the operating system. A check without its tool says unknown |
| Deployment files | `1sec check --files` | Nothing. Kubernetes YAML, Dockerfile, Docker Compose files, CloudFormation, Terraform files and Terraform plans as JSON are read by the program itself. See [deployment check](deployment-check.md) |
| A running Kubernetes cluster | `1sec check --cluster` | Network access to the cluster API, and a token or client certificate that may list its objects. See [deployment check](deployment-check.md#check-a-running-cluster) |
| YARA rules for new files | `known_bad_files` | The `yara` program |

AI explanations need a separately selected local or remote provider. Local rules don't.

## Optional updates

A bare interactive `1sec` checks the latest release tag on GitHub at most once a day. Set `ONESEC_NO_UPDATE=1` for offline use, or turn off automatic checks with `1sec update --remind off`. The engine, help, release lookup and JSON output work without Cosign.

Only an explicit **Yes** on an eligible installation can run Cosign and relaunch `1sec --version`. Stop the engine first. The updater verifies signed manifests, checks archive hashes and attempts to restore the previous program if the version check fails. Check the installed version before restarting a service. A missing or unsupported verifier prevents the update.

Installer-managed Linux copies require a valid receipt. For standalone archives on Windows, macOS and Linux, run as a regular user in a private folder under your home directory. Both the installed version and its replacement must match signed standalone downloads. Package managers, bundles, shared folders and linked copies require manual steps. See the [update instructions](../README.md) for directory requirements and backup behavior.

## Checking signed standalone archives

Run the opt-in Go test against a local cache of official downloads. Set `ONESEC_RELEASE_FIXTURES` to an absolute directory with a folder for the exact tag. Put the six standalone archives, `checksums.txt` and `checksums.txt.sigstore.json` in that folder. Set `ONESEC_TEST_COSIGN` to the absolute path of your trusted Cosign executable and `ONESEC_TEST_RELEASE` to the exact stable tag, including the leading `v`. Set `ONESEC_TEST_REVISION` to the full 40-character Git commit ID independently confirmed for that tag. Run this check in the checkout for the same release so the expected compiler comes from its `go.mod`.

```sh
go test -tags=signedarchives -count=1 -run '^TestSignedArchives$' -timeout=5m -v ./internal/releaseupdate
```

Leave both the tag and revision unset to test the v0.6.9 and v0.7.0 references. Supplying just one stops the test. Each target must have a valid signed manifest, a matching archive digest and the expected program path, source revision, clean Git state, compiler and build target. The test also checks that a changed download is rejected. It never runs a downloaded program. Each target still needs a separate native upgrade and rollback test.

## Evidence for each release

Each release needs its own evidence for each target. Keep results for the standalone archive separate from the optional two-executable Rust bundle. An archive name or a build setting alone cannot establish the runtime dependencies of a download.

- Final archives matched to the selected version, target, verified checksums and signatures.
- The packaged README, license and included guides matched to the tagged source. The archive README comes from `packaging/archive/README.md` in the repository.
- A clean-machine start for each of the six targets with no helper or provider present.
- Installation, upgrade, rollback and removal on each supported system.
- Useful behavior from each module on suitable input. Starting a module isn't proof of this.
