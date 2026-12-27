# 1-SEC release package

## Which download do I have?

Keep the original archive name. It tells you the variant, version, operating system, and processor, in that order. The release uses these naming patterns:

| Variant | Archive filename pattern | Checksum list for this archive |
| --- | --- | --- |
| Standalone | `1sec_VERSION_OS_ARCH.EXT` | `checksums.txt` |
| With Rust | `1sec-with-rust_VERSION_OS_ARCH.EXT` | `sidecar-bundle-checksums.txt` |

Both checksum lists are **separate release downloads**, not files inside the archive. Match the full filename to the entry in the verified list from the same release. A matching name is not proof of authenticity.

| Your system | OS in the filename | File format | Main executable |
| --- | --- | --- | --- |
| Windows | `windows` | `.zip` | `1sec.exe` |
| macOS | `darwin` | `.tar.gz` | `1sec` |
| Linux | `linux` | `.tar.gz` | `1sec` |

For the processor, `amd64` means x86-64 (Intel or AMD); `arm64` means 64-bit Arm, including Apple silicon. For example, a macOS archive ending in `_darwin_arm64.tar.gz` is for Apple silicon; `_darwin_amd64.tar.gz` is for an Intel Mac.

## After you extract it

Extract into an empty folder so old files don't masquerade as part of the download. Look beside this README:

- **Standalone:** one application executable, named in the table above. There is no `BUNDLE.md` and no `1sec-engine` or `1sec-engine.exe`. The included `install.sh` is a network downloader, not an offline installer. You don't need it to read this guide or the files below.
- **With Rust:** `BUNDLE.md` and a matching companion named `1sec-engine.exe` on Windows or `1sec-engine` on macOS and Linux. For this variant, keep the main executable and companion together. Read `BUNDLE.md` for the bundle-specific instructions. This archive does not include `install.sh`.

If the filename and folder disagree, or you no longer have the filename and can't establish the target, stop before installing. The contents can distinguish variants, but the name of the executable does not identify its processor. Go back to the original archive and release record rather than guessing from the extracted folder.

## Read the executable's build identity offline

After verifying the download, open a terminal in the freshly extracted folder. Select the file in that folder explicitly. A bare command can pick up an older copy on your search path.

| Terminal | Read this copy's build information |
| --- | --- |
| Linux or macOS shell | `./1sec version --json` |
| Windows PowerShell | `.\1sec.exe version --json` |

The command prints one JSON record without reading reports or contacting a service.

Here is a fictional example, not a shipped release record:

```json
{
  "schema": "1sec-version-v1",
  "version": "0.0.0-fixture",
  "commit": null,
  "build_date": null,
  "go_version": null,
  "os": "darwin",
  "arch": "arm64"
}
```

- `schema` identifies the record format, not the application release.
- `version`, `os`, and `arch` describe the executable's reported build identity. Compare them with the original archive's version and target pair. A disagreement or an unknown value leaves that identity comparison unresolved.
- `commit` is a short build revision; `build_date` and `go_version` are build metadata. A `null` value means unavailable, not an empty value, and is not proof of a bad or good build.
- This report does not identify the optional Rust bundle, verify a signature or checksum, prove the executable has no runtime dependencies, or establish module availability or health. Use the independently verified release record for authenticity and the package variant clues above for bundle contents.

## Before removing a manual archive installation

Stop the program first. Open a terminal in a **second, separately verified extraction of the same build**. Keep that folder separate from the installation you want to remove. Replace the example path with the absolute path of the existing installation, keeping the quotes.

| Terminal | Preview files in the existing installation |
| --- | --- |
| Linux or macOS shell | `./1sec uninstall --archive-dir "$HOME/Existing 1sec"` |
| Windows PowerShell | `.\1sec.exe uninstall --archive-dir "$HOME\Existing 1sec"` |

These examples only preview removal. Check the reported paths before proceeding. To remove both executables, use the matching Rust bundle for verification. Add `--binary-only` to keep the optional sidecar.

User data, settings, profiles, logs and alert history stay in place. Never delete a shared directory to remove the program. If another tool manages the installation, use that tool instead.

## Files to read offline

- [Default configuration](configs/default.yaml) lists the settings supplied with this package.
- [Local advisory guide](docs/local-advisory.md) describes an optional feature.
- [License](LICENSE) gives the terms for this copy.

Linux packages also include systemd examples. These are support files, not additional application executables.

## More information online

[Online: 1-SEC documentation](https://1-sec.dev/docs) covers the wider product. The site is not needed to read the files above.
