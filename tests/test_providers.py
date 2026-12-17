"""Cross-runner contract: whichever runner launches a reviewer, the same isolation holds.

Council's two runners each built their own CLI flags and drifted: its plan-bound Codex review left
multi_agent, computer_use and browser_use on. Both runners now take their switches from
providers.py, and this test inspects what each one actually launches. No model is called."""
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_ask  # noqa: E402
import test_runner  # noqa: E402

P = test_runner.runner.P
SEATS = ("codex", "claude", "gemini")
CLOSED = {"network": False, "mcp": False, "hooks": False, "writes": False, "commands": False,
          "outside_sandbox_features": [], "env_inherited": False}


# Pinned here, not read from providers.py, so shrinking the policy fails this test.
CODEX_MUST_DISABLE = {"apps", "plugins", "hooks", "multi_agent", "computer_use", "browser_use"}


def closed(profile, seat=None, argv=()):
    problems = {k: v for k, v in profile.items() if v != CLOSED.get(k, v)}
    if seat == "gemini" and problems.get("network") is True:
        # The one known opening: agy's search_web has no deny rule (live, 1.5.32), so it is reported and
        # warned about instead. Page reads, the way to fetch a chosen URL, must still be shut.
        del problems["network"]
        if profile.get("page_reads"):
            problems["page_reads"] = True
    if seat == "codex":
        disabled = {argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--disable"}
        missing = sorted(CODEX_MUST_DISABLE - disabled)
        if missing:
            problems["left_on"] = missing
    return problems


class AskReadRounds(unittest.TestCase):
    setUp = test_ask.AskTests.setUp
    invoke = test_ask.AskTests.invoke
    invocation_record = test_ask.AskTests.invocation_record
    settings = test_ask.AskTests.settings

    def test_every_read_round_is_closed(self):
        for seat in SEATS:
            with self.subTest(seat=seat):
                code, result = self.invoke(seat)
                self.assertEqual(code, 0, result)
                argv = self.invocation_record()["argv"]
                settings = self.settings(argv) if seat != "codex" else {}
                self.assertEqual(closed(P.profile(seat, argv, settings), seat, argv), {}, argv)


class RunnerReviews(unittest.TestCase):
    setUp = test_runner.RunnerTests.setUp
    invoke = test_runner.RunnerTests.invoke
    git = test_runner.RunnerTests.git

    def launched(self, path, seat):
        argv = json.loads((path.parent / "command.json").read_text())
        settings = {}
        if seat == "gemini":
            settings = json.loads((path.parent / "gemini-settings.json").read_text())
        return argv, settings

    def test_every_plan_review_and_inspection_is_closed(self):
        for seat, host in (("codex", "claude"), ("claude", "codex"), ("gemini", "claude")):
            for mode, extra in (("review", ("--reviewer", seat)),
                                ("inspect", ("--inspector", seat, "--base", self.base))):
                with self.subTest(seat=seat, mode=mode):
                    code, record, path, error = self.invoke(host=host, mode=mode, extra=extra)
                    self.assertEqual(code, 0, (record, error))
                    argv, settings = self.launched(path, seat)
                    self.assertEqual(closed(P.profile(seat, argv, settings), seat, argv), {}, argv)

    def test_codex_builds_keep_outside_sandbox_features_and_web_off(self):
        self.git("checkout", "-q", "-b", "work")
        code, record, path, error = self.invoke(host="claude", mode="build",
                                                extra=("--builder", "codex", "--unreviewed-spec", "--proof", "true"))
        self.assertIsNotNone(path, error)
        argv, _ = self.launched(path, "codex")
        profile = P.profile("codex", argv)
        self.assertEqual(closed(profile, "codex", argv).get("left_on"), None)
        self.assertTrue(profile["env_inherited"], "builds keep the user's environment for their proof commands")
        self.assertFalse(profile["network"])
        self.assertFalse(profile["hooks"])


class ProfileSelfTest(unittest.TestCase):
    """The checker must catch an open command, or the contract above proves nothing."""

    def test_open_commands_are_reported(self):
        self.assertTrue(P.profile("codex", ["exec", "-s", "workspace-write"])["network"])
        self.assertEqual(P.profile("codex", ["--disable", "apps"])["outside_sandbox_features"],
                         ["browser_use", "computer_use", "hooks", "multi_agent", "plugins"])
        self.assertTrue(P.profile("claude", ["-p", "--tools", "Read,WebFetch"])["network"])
        self.assertTrue(P.profile("claude", ["-p"])["mcp"])
        self.assertTrue(P.profile("gemini", [], {"permissions": {"deny": ["write_file(*)"]}})["network"])


if __name__ == "__main__":
    unittest.main()
