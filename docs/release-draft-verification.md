# Verifying a release draft

Before creating a version tag, run `go mod tidy -diff` with the Go version
from `go.mod` in a clean checkout of the selected engine commit. GoReleaser
runs this check again in its packaging hook. Resolve any difference and wait
for CI on the corrected commit before tagging.

A version tag starts a draft staging workflow. It does not publish the draft or
make it the latest release. Staging refuses to overwrite an existing release
for that tag and requires exactly one regular release-notes file.

The workflow stages standalone archives and SPDX SBOMs, a deb and an rpm
package for Linux on amd64 and arm64, Rust binaries and
bundles containing both binaries, across Linux, macOS and Windows for amd64 and
arm64. It retains the original artifact hashes before attestation, verifies
downloaded inputs before assembling bundles, and checks the completed draft
against those original hashes. A green staging result requires all 34 expected
uploads, with matching names, sizes and SHA-256 digests, on the same draft
release ID.

## Release asset legend

The count of 34 comprises several different kinds of files. Only 12 are complete
application archives. The following filename patterns describe the current
staging inventory, not proof that a particular release is available or verified.
`VERSION` omits the tag's leading `v`, `OS` is `linux`, `darwin` or `windows`,
and `ARCH` is `amd64` or `arm64`. `EXT` is `zip` on Windows and `tar.gz`
elsewhere; `EXE` is `.exe` on Windows and empty elsewhere.

| Family | Filename pattern | Count | What it represents |
| --- | --- | ---: | --- |
| Go | `1sec_VERSION_OS_ARCH.EXT` | 6 | Standalone application archive |
| Go | `1sec_VERSION_OS_ARCH.EXT.sbom.json` | 6 | SPDX inventory for the matching standalone archive, not an installer |
| Go | `1sec_VERSION_ARCH.deb` | 2 | Package for Debian and Ubuntu with the program of the Linux archive |
| Go | `1sec-VERSION.CPU.rpm` | 2 | The same for Fedora and others; `CPU` is `x86_64` or `aarch64` |
| Go | `checksums.txt` | 1 | Checksum manifest of the archives, their SBOMs and the packages |
| Go | `checksums.txt.sigstore.json` | 1 | Signature bundle for that manifest |
| Rust | `1sec-engine-OS-ARCHEXE` | 6 | Companion-only binary, not the standalone application |
| Rust | `rust-checksums.txt` | 1 | Companion checksum manifest |
| Rust | `rust-checksums.txt.sigstore.json` | 1 | Signature bundle for that manifest |
| Bundle | `1sec-with-rust_VERSION_OS_ARCH.EXT` | 6 | Combined application archive |
| Bundle | `sidecar-bundle-checksums.txt` | 1 | Combined-archive checksum manifest |
| Bundle | `sidecar-bundle-checksums.txt.sigstore.json` | 1 | Signature bundle for that manifest |

That is 18 Go assets, 8 Rust assets and 8 bundle assets. The Rust companion
filenames deliberately contain no version field; identical filenames can appear
in different releases. Keep their original release record and manifest together
rather than inferring a version from the name. The signature bundle and SBOM
are metadata, not alternate applications. A missing or mismatched record leaves
identity unresolved; the filename, count and inventory alone do not establish
authenticity, compatibility, module health or native execution.

## Native archive checks

After verifying all 34 assets as above, run **Native release package checks**
from the exact main commit used for the tag. Supply the tag and a JSON
object named `assets` with one key per archive filename. Each of the 12
values must contain the numeric GitHub asset `id` and the full `digest`
including its `sha256:` prefix. Copy those values from the independently
verified receipt. Keep credentials and download URLs out of the inputs.

The workflow has read access to repository contents. It checks the bytes
again and runs version, configuration and offline self-test commands with
disposable state. It compares the agent in both archives and checks the
bundled scanner version. It cannot publish a release or start a service.
A runner that cannot download a draft or execute a package provides no
runtime evidence. Record that limitation separately from a successful test.

## Before approval to promote

- Bind the exact engine and dashboard commits to one release. Check version
  strings, release notes, documentation and download links against that pair.
- Read back all 34 assets from the exact draft. Independently verify the three
  signed checksum manifests, the tag-scoped release-workflow identity and
  GitHub Actions OIDC issuer, and the artifact attestations. Compare the bytes
  and inspect the standalone SPDX SBOMs. The workflow does not supply a separate
  SBOM for every Rust binary, combined bundle, deb or rpm. Staging compares the
  program inside each deb and rpm with the one in the matching archive.
- Unpack and test the published formats on their supported operating systems
  and architectures using disposable state. A cross-build or a digest check is
  not a native smoke test. Record any unsupported or untested target explicitly.
- Verify the engine/dashboard contracts, scoped provider outcomes and guarded
  setup on the same candidate. Keep synthetic status, actual provider responses,
  account integration and observed enforcement effects distinct.
- Rehearse restoring the previously verified assets and compatible data. Do not
  overwrite a released artifact, erase original evidence, or automatically
  start a service or replay an action during rollback.

The seven offline metadata fixtures test draft identity, asset inventory,
unexpected or replaced bytes, and release-notes selection. They do not run the
release workflow, produce a signed artifact, or satisfy the checks above. A
tag or attestation can still expose metadata on a public repository. Only the
release owner should approve a coordinated promotion after independent review.
