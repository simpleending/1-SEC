"""Offline, test-only link check for the short packaged README; never fetch URLs.

The packaged guide deliberately uses simple Markdown inline links. Reject other
link-like constructs rather than silently treating their targets as covered.
This is not a general Markdown renderer or a test of the shipped executable.
"""
from pathlib import Path, PurePosixPath
import re
import json
import unittest
from urllib.parse import urlsplit

# Only simple link labels + literal paths, no nested parentheses or escapes.
LINK = re.compile(r"\[([^\[\]\n]+)\]\(([^()\s]+)\)")
EXTERNAL = {"https://1-sec.dev/docs"}
ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "packaging/archive/README.md"
def check_links(guide, members):
    targets = []
    for n, line in enumerate(guide.splitlines(), 1):
        matches = list(LINK.finditer(line))
        rest = LINK.sub("", line)
        if any(x in rest for x in ("[", "]", "<", ">", "://")) or "![" in line:
            raise ValueError(f"line {n}: use simple inline links, no embeds or raw URLs")
        for match in matches:
            label, target = match.groups()
            if label.startswith("Online: "):
                if target not in EXTERNAL:
                    raise ValueError(f"line {n}: not an allowed documentation URL")
            else:
                parsed = urlsplit(target)
                path = PurePosixPath(target)
                if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment
                    or path.is_absolute() or ".." in path.parts or str(path) != target
                    or not re.fullmatch(r"[A-Za-z0-9_./-]+", target)):
                    raise ValueError(f"line {n}: expected a literal package-relative path")
                if target not in members:
                    raise ValueError(f"line {n}: {target} not in archive layout")
            targets.append(target)
    if not targets:
        raise ValueError("packaged README has no documentation links")
    return targets

# Parse a deliberately narrow subset of the reviewed archive file declarations.
# These are structural headers, NOT an inventory of files that should exist.
# New archive syntax must be reviewed instead of silently yielding a smaller set.
HEADERS = {
    "default": (
        "    ids: [1sec]", "    formats:", "      - tar.gz",
        '    name_template: &agent-archive "{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}"',
        "    format_overrides:", "      - goos: windows", "        formats:", "          - zip",
    ),
    "linux": ("    ids: [1sec-linux]", "    formats: [tar.gz]",
              "    name_template: *agent-archive"),
}
MAP = "      - src: packaging/archive/README.md"
STRIP = "        strip_parent: true"
LITERAL = re.compile(r"      - ((?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*)")
YAML_RESERVED = {"yes", "no", "true", "false", "null", "on", "off"}

def recipe_members(recipe):
    """Read only this version's archive files lists. Fail closed on other syntax."""
    lines = [line for line in recipe.splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if sum(line == "archives:" for line in lines) != 1:
        raise ValueError("expected one block-style archives declaration")
    index = lines.index("archives:") + 1
    block = []
    while index < len(lines) and lines[index].startswith((" ", "\t")):
        block.append(lines[index])
        index += 1
    idx = 0
    inventories = {}
    while idx < len(block):
        match = re.fullmatch(r"  - id: (default|linux)", block[idx])
        if not match or match[1] in inventories:
            raise ValueError("new or duplicate archive layout: review recipe")
        name = match[1]
        idx += 1
        header = (*HEADERS[name], "    files:")
        if tuple(block[idx:idx+len(header)]) != header:
            raise ValueError(f"{name}: unrecognized archive header")
        idx += len(header)
        names = set()
        mapped = False
        while idx < len(block) and not block[idx].startswith("  - id: "):
            line = block[idx]
            idx += 1
            if line == MAP:
                if block[idx:idx+1] != [STRIP]:
                    raise ValueError(f"{name}: README must land at archive root")
                idx += 1
                mapped = True
                target = "README.md"
            else:
                scalar = LITERAL.fullmatch(line)
                if not scalar:
                    raise ValueError(f"{name}: unsupported file entry: {line}")
                target = scalar[1]
                if (target.lower() in YAML_RESERVED or not re.search(r"[A-Za-z]", target)
                    or ("/" not in target and target[0].isdigit())
                    or target == "README.md"):
                    raise ValueError(f"{name}: ambiguous scalar or repository README: {target}")
            if target in names:
                raise ValueError(f"{name}: duplicate destination {target}")
            names.add(target)
        if not mapped:
            raise ValueError(f"{name}: packaged README not selected")
        inventories[name] = frozenset(names)
    if set(inventories) != set(HEADERS):
        raise ValueError("missing archive layout")
    return inventories

def validate_recipe(guide, recipe):
    inventories = recipe_members(recipe)
    result = {}
    for system, name, exe in (("windows", "default", "1sec.exe"),
                              ("macos", "default", "1sec"),
                              ("linux", "linux", "1sec")):
        # Members in files[] come only from this recipe. Engine names are the
        # previously reviewed target names; binary content is not tested.
        plain = inventories[name] | {exe}
        result[system, "standalone"] = check_links(guide, plain)
        if "install.sh" not in plain:
            raise ValueError(f"{name}: optional model expected to remove install.sh")
        # Optional case MODELS the existing bundler's inherit/drop/add transform.
        # This is not an inspection of an actual release bundle.
        helper = "1sec-engine.exe" if system == "windows" else "1sec-engine"
        optional = (plain - {"install.sh"}) | {"BUNDLE.md", helper}
        result[system, "optional-model"] = check_links(guide, optional)
    return result

class PackagedReadme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.recipe = (ROOT / ".goreleaser.yaml").read_text(encoding="utf-8")
        cls.guide = GUIDE.read_text(encoding="utf-8")

    def test_offline_build_identity_example_matches_version_fixture(self):
        section = self.guide.split("## Read the executable's build identity offline\n", 1)[1]
        section = section.split("\n## Files to read offline", 1)[0]
        self.assertIn("`./1sec version --json`", section)
        self.assertIn(r"`.\1sec.exe version --json`", section)
        self.assertNotRegex(section, r"`1sec(?:\.exe)? version --json`")
        self.assertIn("fictional example", section)
        example = json.loads(section.split("```json\n", 1)[1].split("\n```", 1)[0])
        source = (ROOT / "cmd/1sec/version_identity_test.go").read_text(encoding="utf-8")
        fixture = [json.loads(value) for value in re.findall(r'`({"schema":"1sec-version-v1".*?})`', source)]
        self.assertIn(example, fixture)
        self.assertEqual(example["schema"], "1sec-version-v1")
        self.assertEqual((example["os"], example["arch"]), ("darwin", "arm64"))
        self.assertIsNone(example["commit"])
        for caveat in ("does not identify the optional Rust bundle", "verify a signature or checksum", "module availability or health"):
            self.assertIn(caveat, section)

    def test_archive_preview_selects_second_copy_and_quotes_the_target(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        link = re.search(r"\]\((docs/security-updates/[0-9-]+-v[0-9.]+\.md)#removing-the-program\)", readme)
        self.assertIsNotNone(link, "Link to the archive removal instructions")
        notes = ROOT / link[1]
        self.assertIn("\n## Removing the program\n", notes.read_text(encoding="utf-8"))
        for path in (GUIDE, ROOT / "docs/agents.md", notes):
            with self.subTest(document=path.name):
                guide = path.read_text(encoding="utf-8")
                examples = re.findall(r"`([^`\n]*uninstall --archive-dir [^`\n]+)`", guide)
                self.assertCountEqual(examples, [
                    './1sec uninstall --archive-dir "$HOME/Existing 1sec"',
                    r'.\1sec.exe uninstall --archive-dir "$HOME\Existing 1sec"',
                ])
                self.assertIn("same build", guide)
                self.assertIn("--binary-only", guide)

    def test_actual_declared_files_are_link_complete(self):
        result = validate_recipe(self.guide, self.recipe)
        self.assertEqual(len(result), 6)
        for links in result.values():
            self.assertIn("LICENSE", links)

    def test_removing_linked_file_from_actual_recipe_fails(self):
        for name in ("default", "linux"):
            begin = self.recipe.index("  - id: " + name + "\n")
            for target in ("configs/default.yaml", "LICENSE", "docs/local-advisory.md"):
                whole = "      - " + target + "\n"
                ix = self.recipe.index(whole, begin)
                end = self.recipe.find("  - id: ", begin + len("  - id: " + name))
                self.assertTrue(end == -1 or ix < end)
                mutated = self.recipe[:ix] + self.recipe[ix+len(whole):]
                with self.subTest(archive=name, target=target), self.assertRaisesRegex(
                        ValueError, re.escape(target) + " not in archive layout"):
                    validate_recipe(self.guide, mutated)

    def test_rejects_wrong_or_ambiguous_mapping(self):
        for changed in (self.recipe.replace(MAP, "      - README.md", 1),
                        self.recipe.replace(STRIP, "        strip_parent: false", 1),
                        self.recipe.replace(MAP, "      - 'docs/*.md'", 1),
                        self.recipe.replace("      - LICENSE\n", "      - LICENSE\n      - LICENSE\n", 1),
                        self.recipe.replace("  - id: linux", "  - id: default", 1),
                        self.recipe.replace("    files:", "    other_files:", 1),
                        self.recipe.replace("    files:", "    files:\n      - src: elsewhere.md", 1),
                        self.recipe.replace("archives:", "archives:\narchives:", 1)):
            with self.subTest(mutated=True), self.assertRaises(ValueError):
                validate_recipe(self.guide, changed)

    def test_rejects_absent_local_link_and_implicit_remote_links(self):
        bad = ("[Bundle guide](docs/sidecar-bundles.md)", "[Docs](https://1-sec.dev/docs)",
               "[Online: docs](https://example.net/)", "[Online: docs](docs/local-advisory.md)",
               "[docs](../README.md)", "[docs](/README.md)", "[docs](//example.net/README.md)",
               "[docs](README.md#anchor)", "[docs](%2e%2e/test)", "[docs][ref]",
               '<a href="elsewhere">read</a>', "![badge](https://1-sec.dev/docs)", "https://1-sec.dev/docs")
        members = recipe_members(self.recipe)["default"]
        for sample in bad:
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                check_links(sample, members)

if __name__ == "__main__":
    unittest.main()
