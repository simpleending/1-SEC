import contextlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("native", Path(__file__).with_name("check_native_packages.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class DraftChecks(unittest.TestCase):
    def setUp(self):
        self.tag = "v1.2.3"
        self.sha = "a" * 40
        self.repo = "simpleending/1-SEC"
        self.names = native.archives(self.tag, "linux", "amd64")
        digest = "sha256:" + native.hashlib.sha256(b"sample").hexdigest()
        self.assets = {name: {"id": i, "digest": digest} for i, name in enumerate(self.names, 1)}
        self.ref = {"object": {"type": "commit", "sha": self.sha}}
        self.release = {"id": 12, "tag_name": self.tag, "draft": True, "prerelease": False,
                        "assets": [dict(record, name=name, state="uploaded")
                                   for name, record in self.assets.items()]}

    def select(self):
        with patch.object(native.subprocess, "check_output",
                          side_effect=[json.dumps(self.ref), json.dumps(self.release)]) as get:
            native.draft_selection(self.repo, "12", self.tag, self.sha, self.names, self.assets)
            self.assertEqual([call.args[0][2:4] for call in get.call_args_list],
                             [["--method", "GET"], ["--method", "GET"]])

    def test_exact_selection(self):
        self.select()

    def test_changed_selection(self):
        for record, key, new in [(self.ref["object"], "sha", "b" * 40),
                                 (self.release, "draft", False), (self.release, "id", 11),
                                 (self.release, "tag_name", "v1.2.4"),
                                 (self.release["assets"][0], "id", 7),
                                 (self.release["assets"][1], "digest", "sha256:" + "0" * 64)]:
            with self.subTest(key=key), patch.dict(record, {key: new}), self.assertRaises(ValueError):
                self.select()

    def test_separate_download_and_native_steps(self):
        def request(cmd, **options):
            self.assertTrue(options["check"])
            if cmd[1] == "api":
                options["stdout"].write(b"sample")
            else:
                self.assertEqual(cmd[1:3], ["attestation", "verify"])
                for arg, value in [("--source-digest", self.sha), ("--signer-digest", self.sha),
                                   ("--source-ref", "refs/tags/" + self.tag),
                                   ("--signer-workflow", self.repo + "/.github/workflows/release.yml")]:
                    self.assertEqual(cmd[cmd.index(arg) + 1], value)
                self.assertIn("--deny-self-hosted-runners", cmd)

        with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {
                "RELEASE_TAG": self.tag, "RELEASE_SHA": self.sha, "DRAFT_ID": "12",
                "GITHUB_SHA": "d" * 40, "GITHUB_REPOSITORY": self.repo, "TARGET_OS": "linux",
                "RUNNER_ARCH": "X64", "TARGET_CPU": "amd64", "RUNNER_TEMP": temp,
                "RELEASE_ASSETS": json.dumps(self.assets)}, clear=True))
            stack.enter_context(patch.object(native.platform, "system", return_value="Linux"))
            stack.enter_context(patch.object(native.subprocess, "check_output",
                                            side_effect=[json.dumps(self.ref), json.dumps(self.release)]))
            calls = stack.enter_context(patch.object(native.subprocess, "run", side_effect=request))
            smoke = stack.enter_context(patch.object(native, "smoke", return_value=b"matched"))
            with patch.object(native.sys, "argv", ["script", "draft-download"]):
                native.main()
            self.assertEqual(calls.call_count, 4)
            smoke.assert_not_called()
            with patch.object(native.sys, "argv", ["script", "draft-verify"]):
                native.main()
            self.assertEqual(calls.call_count, 4)
            self.assertEqual([c.args[2] for c in smoke.call_args_list], [self.sha] * 2)

    def test_draft_workflow(self):
        workflow = Path(__file__).parent / "workflows"
        public = (workflow / "check-native-packages.yml").read_text(encoding="utf8")
        draft = (workflow / "check-native-draft.yml").read_text(encoding="utf8")
        self.assertNotIn("contents: write", public)
        self.assertIn("permissions: {}", draft)
        self.assertIn("github.ref == 'refs/heads/main'", draft)
        self.assertIn("persist-credentials: false", draft)
        self.assertEqual(draft.count("github.token"), 1)
        self.assertNotIn("github.token", draft.split("draft-download", 1)[1])
        self.assertEqual(public.split("matrix:", 1)[1].split("runs-on:", 1)[0],
                         draft.split("matrix:", 1)[1].split("runs-on:", 1)[0])
