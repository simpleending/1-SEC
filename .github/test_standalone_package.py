"""Offline check that docs/standalone-package.md matches source. Runs no executable."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
read = lambda name: (ROOT / name).read_text(encoding="utf-8")
DOC = read("docs/standalone-package.md")

# Every non-test file that can start another program. A new one needs a review
# of whether the standalone package still works without it.
STARTS_PROGRAMS = {
    "cmd/1sec/cmd_check.go", "cmd/1sec/cmd_docker.go", "cmd/1sec/cmd_doctor.go",
    "internal/core/file_hunt.go", "internal/core/response_actions.go",
    "internal/core/rustsidecar.go",
    # Reviewed for 0.7.2: each reads through a program of the system or of the
    # operator, and only for a feature somebody asked for or that is skipped
    # without it. All other checks work without them.
    "internal/collect/journald.go", "internal/hostcheck/hostcheck.go",
    "internal/knownbad/knownbad.go",
    "internal/modules/runtime/file_origin.go", "internal/modules/runtime/start_darwin.go",
    "internal/cryptoscan/roots_darwin.go", "internal/modules/ransomware/backups.go",
    # 1sec mcp-gateway starts the MCP server that the person names after --.
    "internal/mcpgate/gateway.go", "internal/mcpgate/process_unix.go",
    "internal/mcpgate/process_windows.go",
    # 1sec restore reads copies through zfs, snapper, restic, borg or PowerShell,
    # only when a person asks for it.
    "internal/restore/folders.go", "internal/restore/programs.go",
    "internal/restore/shadow_windows.go",
    # 1sec scan install starts npm or pip, and only when a person asks for an
    # install through it. No other check needs them.
    "cmd/1sec/cmd_scan_install.go",
    # 1sec service calls systemctl, launchctl or sc when an administrator asks.
    "cmd/1sec/service_tool.go",
    # An approved maintenance transaction may verify a manifest with Cosign
    # and reopen the same CLI in version-only mode. Neither runs at startup.
    "cmd/1sec/update_install.go", "internal/releaseupdate/release.go",
}


def setting(config, path):
    section, key = path.split(".")
    block = re.search(rf"(?ms)^{section}:.*?(?=^\S|\Z)", config)
    if block is None:
        raise ValueError(f"{section} is missing")
    values = re.findall(rf"(?m)^  {key}:[ \t]*(\S+)", block[0])
    if len(values) != 1:
        raise ValueError(f"expected one {path}")
    return values[0]


def go_sources():
    for top in ("cmd", "internal", "pkg"):
        for path in (ROOT / top).rglob("*.go"):
            if not path.name.endswith("_test.go") and "testdata" not in path.parts:
                yield path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8")


class StandalonePackage(unittest.TestCase):
    def test_targets_match_the_build_recipe(self):
        recipe = read(".goreleaser.yaml")
        shared = re.search(r"(?ms)^    goos:\n(.*?)^    goarch:\n(.*?)^    ldflags:", recipe)
        items = lambda text: re.findall(r"- (\w+)", text)
        systems = items(shared[1]) + re.findall(r"(?m)^    goos: \[(\w+)\]$", recipe)
        built = {f"{system}/{cpu}" for system in systems for cpu in items(shared[2])}
        rows = re.findall(r"(?m)^\| (\w+/\w+) \| `(\S+)` \| `(\S+)` \| `CGO_ENABLED=0` \|$", DOC)
        self.assertEqual({row[0] for row in rows}, built)
        self.assertEqual(len(rows), 6)
        self.assertEqual(re.findall(r"CGO_ENABLED=(\d)", recipe), ["0"])
        for target, archive, engine in rows:
            windows = target.startswith("windows/")
            self.assertEqual((archive, engine), (".zip", "1sec.exe") if windows else (".tar.gz", "1sec"))

    def test_module_list_matches_the_engine(self):
        registry = read("internal/builtin/modules.go")
        packages = {alias or path.rsplit("/", 1)[1]: path for alias, path in
                    re.findall(r'(?m)^\t(\w+ )?"github\.com/1sec-project/1sec/(internal/modules/\w+)"$', registry)}
        packages = {name.strip(): path for name, path in packages.items()}
        names = []
        for package in re.findall(r"(?m)^\t\t(\w+)\.New\(\),$", registry):
            text = "".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / packages[package]).glob("*.go"))
                           if not p.name.endswith("_test.go"))
            constant = re.search(r'(?m)^(?:const |\t)ModuleName\s*=\s*"(\w+)"', text)
            self.assertIsNotNone(constant, package)
            names.append(constant[1])
        section = DOC.split("## Included modules")[1].split("\n\n")[1]
        self.assertEqual(re.findall(r"`(\w+)`", section), names)
        self.assertEqual(len(set(names)), 16)

    def test_optional_features_are_off_by_default(self):
        config = read("configs/default.yaml")
        for path in ("rust_engine.enabled", "cloud.enabled", "collectors.enabled", "token_vault.enabled"):
            with self.subTest(path):
                self.assertIn(f"`{path}`", DOC)
                self.assertEqual(setting(config, path), "false")
        self.assertIn("`enforcement.dry_run`", DOC)
        self.assertEqual(setting(config, "enforcement.dry_run"), "true")

    def test_no_new_program_or_c_dependency(self):
        starts, c_users = set(), set()
        for name, text in go_sources():
            if '"os/exec"' in text:
                starts.add(name)
            if re.search(r'(?m)^(import\s+|\t)"C"$', text):
                c_users.add(name)
        self.assertEqual(starts, STARTS_PROGRAMS)
        self.assertEqual(c_users, set())

    def test_only_explicit_eligible_upgrades_use_cosign_and_restart(self):
        ui = read("cmd/1sec/update_prompt.go")
        cli = read("cmd/1sec/update_install.go")
        assets = read("internal/releaseupdate/release.go")
        self.assertIn("Cosign", DOC)
        self.assertIn("1sec --version", DOC)
        self.assertIn("err == nil && p.confirmed && p.automatic", ui)
        self.assertEqual(ui.count("installUpdate"), 1)
        self.assertIn("target != currentUpdateTarget()", cli)
        target = read("cmd/1sec/update_target.go")
        self.assertLess(target.index("get(current, u.VerifyCurrent)"), target.index("get(tag,"))
        self.assertEqual(target.count("u.Apply(program, confirm)"), 1)
        self.assertLess(cli.index("installownership.CheckUpgrade"), cli.index("releaseupdate.WithProgram"))
        self.assertLess(cli.index("installownership.Upgrade"), cli.index("exec.CommandContext"))
        self.assertEqual(re.findall(r"exec[.]Command.*", cli), ['exec.CommandContext(check, path, "--version").Output()'])
        self.assertEqual(re.findall(r'exec[.]LookPath[(]"([^"]+)"', assets), ["cosign"])
        self.assertEqual(re.findall(r'\brun[(]"([^"]+)"', assets), ["version", "verify-blob"])
        self.assertEqual(assets.count("exec.Command"), 1)
        self.assertNotIn("os/exec", ui + read("cmd/1sec/cmd_update.go") + read("cmd/1sec/selfupdate.go"))

    def test_local_links_exist(self):
        links = re.findall(r"\]\(([^)]+)\)", DOC)
        self.assertGreater(len(links), 2)
        for link in links:
            self.assertTrue((ROOT / "docs" / link.partition("#")[0]).is_file(), link)


if __name__ == "__main__":
    unittest.main()
