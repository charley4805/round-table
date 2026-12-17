"""Tests for the context controller, the memory agent and the test-case agent. No model is called."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_table as T  # noqa: E402

table, F = T.table, T.F
C = T.load("context")
M = T.load("memory")
S = T.load("scenarios")

AUTH = """def check_access(user, org_id, resource):
    return user.org_id == org_id
"""
AUTH_V2 = """def check_access(user, org_id, resource):
    if user.is_admin:
        return True
    return user.org_id == org_id
"""
API = """from auth import check_access

def get_record(user, org_id, rid):
    if not check_access(user, org_id, rid):
        raise PermissionError()
    return load(rid)
"""
UTIL = """def slugify(text):
    return text.lower()
"""


def scenario_json(rows):
    return "```json\n" + json.dumps({"scenarios": rows}) + "\n```"


ADMIN_ROW = {"id": "S1", "title": "Admin from another org reads a record", "category": "cross-tenant",
             "risk": "critical", "preconditions": "admin user in org B, record in org A",
             "steps": "1. call get_record as admin of org B for org A record",
             "expected": "PermissionError; admins never cross organizations",
             "why_unique": "the new admin branch skips the org check",
             "test": {"framework": "pytest", "path": "tests/test_admin_cross_org.py",
                      "code": "import sys\nsys.exit(1)\n"}}
ENV_ROW = {"id": "S2", "title": "Test runner gets no secrets from the environment", "category": "privacy",
           "risk": "low", "preconditions": "none", "steps": "1. read environment", "expected": "no token present",
           "test": {"framework": "pytest", "path": "tests/test_env.py",
                    "code": "import os, sys\nsys.exit(1 if 'SECRET_TOKEN' in os.environ else 0)\n"}}
COVERED_ROW = {"id": "S3", "title": "Slugify lowercases text", "category": "happy-path", "risk": "low",
               "preconditions": "", "steps": "slugify Hello", "expected": "hello lowercases text slugify",
               "test": {"framework": "pytest", "path": "tests/x.py", "code": "pass\n"}}


class AgentCase(unittest.TestCase):
    """Same fake CLIs and disposable repository as the table tests, with an auth module and a caller."""
    run_table = T.TableTests.run_table
    calls = T.TableTests.calls

    def setUp(self):
        T.TableTests.setUp(self)
        git = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        (self.repo / "auth.py").write_text(AUTH)
        (self.repo / "api.py").write_text(API)
        (self.repo / "util.py").write_text(UTIL)
        (self.repo / "tests").mkdir()
        (self.repo / "tests" / "test_util.py").write_text(
            "from util import slugify\n\ndef test_slugify_lowercases_text():\n    assert slugify('Hello') == 'hello'\n")
        (self.repo / "notes.md").unlink()
        (self.repo / "app.py").write_text(T.APP_V2)     # unchanged here, but reviewers may still cite it
        git("add", ".")
        git("commit", "-qm", "baseline")
        (self.repo / "auth.py").write_text(AUTH_V2)

    def main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = table.main(list(argv))
        return code, json.loads(out.getvalue().splitlines()[-1])


class ContextTests(AgentCase):
    def test_callers_of_changed_symbols_are_added_and_unrelated_files_are_not(self):
        sc = table.scope(type("A", (), {"plan": None, "paths": None, "base": "HEAD"})(), self.repo, [])
        ctx = C.plan(self.repo, self.home, sc, lambda p: False)
        related = {r["path"]: r for r in ctx["related"]}
        self.assertIn("api.py", related)
        self.assertIn("check_access", related["api.py"]["why"])
        self.assertNotIn("util.py", related)
        self.assertIn("authorization", ctx["risk"]["auth.py"]["labels"])
        text = C.brief_section(ctx, self.repo)
        self.assertIn("api.py", text)
        self.assertIn("Related code to check", text)

    def test_repo_map_is_cached_by_content(self):
        C.repo_map(self.repo, self.home)
        with patch.object(C, "analyse", wraps=C.analyse) as analyse:
            C.repo_map(self.repo, self.home)
            self.assertEqual(analyse.call_count, 0)
            (self.repo / "util.py").write_text(UTIL + "\ndef other():\n    pass\n")
            C.repo_map(self.repo, self.home)
            self.assertEqual(analyse.call_count, 1)

    def test_every_reviewer_gets_the_same_context_and_risky_files_lead(self):
        (self.repo / "readme_helper.py").write_text("x = 1\n")
        code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        self.assertGreaterEqual(out["related_files"], 1)
        briefs = sorted(Path(out["run"]).glob("brief-*-p1.md"))
        sections = {b.read_text().split("## Related code to check")[1].split("##")[0] for b in briefs}
        self.assertEqual(len(sections), 1, "identical context for every seat")
        listing = briefs[0].read_text().split("## Files to review")[1]
        self.assertLess(listing.index("auth.py"), listing.index("readme_helper.py"))

    def test_a_secret_in_a_related_file_stops_the_table(self):
        # RT-002/RT-005: related (unchanged) files are put in every brief, so they pass the same gate.
        git = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        (self.repo / "api.py").write_text(API + "\nAWS_KEY = 'AKIA" + "QWERTYUIOPASDFGH'\n")
        git("add", "api.py")
        git("commit", "-qm", "caller with a key")
        code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 2, out)
        self.assertIn("related files", out["error"])
        self.assertIn("api.py", out["error"])
        self.assertEqual(self.calls(), [], "no model was called")
        code, out = self.run_table("--no-cross-exam", "--allow-secrets")
        self.assertEqual(code, 0, out)

    def test_repo_map_keeps_no_secret_tokens_or_ignored_files(self):
        # RT-027: a key in a string literal was saved to the on-disk repo map, ignored files included.
        (self.repo / "config.py").write_text("KEY = 'AKIA" + "QWERTYUIOPASDFGH'\ncheck_access(1)\n")
        (self.repo / "private.py").write_text("hidden_symbol = 1\n")
        rmap = C.repo_map(self.repo, self.home, lambda p: p == "private.py")
        self.assertNotIn("private.py", rmap)
        self.assertNotIn("AKIA" + "QWERTYUIOPASDFGH", rmap["config.py"]["refs"])
        cache = next((self.home / "cache").rglob("map.json")).read_text()
        self.assertNotIn("QWERTYUIOPASDFGH", cache)

    def test_large_files_are_read_only_up_to_the_cap(self):
        # RT-016: the whole file was read into memory before the slice.
        big = self.repo / "big.py"
        big.write_bytes(b"x = 1\n" * 1000)
        with patch.object(C, "MAX_FILE_BYTES", 100):
            self.assertEqual(len(C._head(big)), 100)

    def test_cache_write_failure_does_not_stop_the_map(self):
        # RT-010: a shared fixed temp name raced, and a failed save aborted the review.
        with patch.object(C.secure, "private_write", side_effect=PermissionError("in use")):
            rmap = C.repo_map(self.repo, self.home)
        self.assertIn("auth.py", rmap)

    def test_files_beyond_the_map_cap_are_reported(self):
        # RT-028: files past MAX_MAP_FILES were dropped from the caller search without a word.
        sc = table.scope(type("A", (), {"plan": None, "paths": None, "base": "HEAD"})(), self.repo, [])
        with patch.object(C, "MAX_MAP_FILES", 1):
            ctx = C.plan(self.repo, self.home, sc, lambda p: False)
        self.assertTrue(any("repo map" in o["why"] for o in ctx["omitted"]), ctx["omitted"])

    def test_ignored_files_are_never_added_as_context(self):
        (self.repo / ".roundtableignore").write_text("api.py\n")
        code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        data = json.loads(Path(out["table"]).read_text())
        self.assertNotIn("api.py", [r["path"] for r in data["context"]["related"]])


class ViewerTests(AgentCase):
    def test_table_and_scenario_results_appear_in_the_room(self):
        watch = T.load("watch")
        code, out = self.run_table("--no-cross-exam", "--room", "pr-12")
        self.assertEqual(code, 0, out)
        with patch.dict(os.environ, {"FAKE_ANSWER_CODEX": scenario_json([ADMIN_ROW]),
                                     "FAKE_ANSWER_GEMINI": scenario_json([ENV_ROW]),
                                     "FAKE_ANSWER_CLAUDE": scenario_json([ENV_ROW])}):
            code, scen = self.main("scenarios", "--host", "claude", "--repo", str(self.repo), "--base", "HEAD",
                                   "--seats", "codex,gemini,claude", "--room", "pr-12")
        self.assertEqual(code, 0, scen)
        with patch.object(watch, "ROOT", self.home / "rooms"):
            folder = watch.room_folder("pr-12")
            self.assertIsNotNone(folder)
            texts = [i["text"] for i in watch.room_state(folder)["items"] if i.get("table")]
            self.assertTrue(any("Round Table result" in t and "issue(s)" in t for t in texts), texts)
            self.assertTrue(any("test scenarios" in t and "cross-tenant" in t for t in texts), texts)
            # A link to anything outside the Round Table home is never followed.
            outside = Path(self.tmp.name) / "elsewhere"
            outside.mkdir()
            (outside / "table.json").write_text(json.dumps({"issues": [], "seats": [], "rejected": []}))
            (folder / "tables" / "evil.txt").write_text(str(outside))
            self.assertEqual(len([i for i in watch.room_state(folder)["items"] if i.get("table")]), 2)


class GateTests(AgentCase):
    def test_gate_fails_only_on_serious_confident_unrejected_issues(self):
        code, out = self.run_table()           # SQL injection: critical, confirmed on cross-exam -> high
        run = out["run"]
        code, res = self.main("gate", "--run", run, "--fail-on", "high", "--min-confidence", "high")
        self.assertEqual(code, 1)
        self.assertIn("SQL injection", res["error"])
        self.assertEqual(self.main("gate", "--run", run, "--fail-on", "none")[0], 0)
        self.assertEqual(self.main("gate", "--run", run, "--fail-on", "critical", "--min-confidence", "high")[0], 1)
        data = json.loads((Path(run) / "table.json").read_text())
        for issue in data["issues"]:
            self.main("dispose", "--run", run, "--id", issue["id"], "--verdict", "reject")
        self.assertEqual(self.main("gate", "--run", run, "--fail-on", "low", "--min-confidence", "low")[0], 0,
                         "rejected issues never block")


class GateIncompleteTests(AgentCase):
    def test_gate_fails_when_a_part_was_not_reviewed(self):
        code, out = self.run_table("--no-cross-exam")
        run = out["run"]
        data = json.loads((Path(run) / "table.json").read_text())
        for issue in data["issues"]:
            self.main("dispose", "--run", run, "--id", issue["id"], "--verdict", "reject")
        self.assertEqual(self.main("gate", "--run", run, "--fail-on", "low", "--min-confidence", "low")[0], 0)
        data = json.loads((Path(run) / "table.json").read_text())
        data["incomplete_parts"] = [1]
        (Path(run) / "table.json").write_text(json.dumps(data))
        code, res = self.main("gate", "--run", run, "--fail-on", "low", "--min-confidence", "low")
        self.assertEqual(code, 1)
        self.assertIn("not fully reviewed", res["error"])


class MemoryTests(AgentCase):
    def test_rejection_with_note_suppresses_the_same_single_family_finding_next_time(self):
        code, out = self.run_table("--no-cross-exam")
        data = json.loads(Path(out["table"]).read_text())
        sqli = next(i for i in data["issues"] if i["category"] == "security")
        self.main("dispose", "--run", out["run"], "--id", sqli["id"], "--verdict", "reject",
                  "--note", "lookup is only called with integer ids validated by the router")
        code, out2 = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out2)
        data2 = json.loads(Path(out2["table"]).read_text())
        self.assertEqual(out2["suppressed_known_non_issues"], 1)
        self.assertFalse(any(i["category"] == "security" for i in data2["issues"]))
        self.assertIn("integer ids", Path(out2["report"]).read_text())
        # The note reaches the briefs as a recorded outcome, framed as data.
        brief = (Path(out2["run"]) / "brief-gemini-p1.md").read_text()
        self.assertIn("integer ids validated by the router", brief)
        self.assertIn("never a reason to skip a real defect", brief)
        # An issue two families found independently is never suppressed by an old rejection.
        with patch.dict(os.environ, {"FAKE_ANSWER_CODEX": T.review_json([T.SQLI])}):
            code, out3 = self.run_table("--no-cross-exam")
        data3 = json.loads(Path(out3["table"]).read_text())
        self.assertTrue(any(i["category"] == "security" for i in data3["issues"]))
        # Without memory, nothing is suppressed.
        code, out4 = self.run_table("--no-cross-exam", "--no-memory")
        self.assertEqual(out4["suppressed_known_non_issues"], 0)

    def test_reversing_a_rejection_lifts_its_suppression(self):
        # RT-011: reject then accept left the non_issue entry active, so the defect stayed hidden.
        code, out = self.run_table("--no-cross-exam")
        data = json.loads(Path(out["table"]).read_text())
        sqli = next(i for i in data["issues"] if i["category"] == "security")
        self.main("dispose", "--run", out["run"], "--id", sqli["id"], "--verdict", "reject", "--note", "fine")
        self.main("dispose", "--run", out["run"], "--id", sqli["id"], "--verdict", "accept")
        kinds = [e["kind"] for e in M.load(self.home, self.repo)["entries"]]
        self.assertNotIn("non_issue", kinds)
        code, out2 = self.run_table("--no-cross-exam")
        self.assertEqual(out2["suppressed_known_non_issues"], 0)

    def test_an_accepted_issue_becomes_a_blind_spot_for_the_families_that_missed_it(self):
        code, out = self.run_table("--no-cross-exam")
        data = json.loads(Path(out["table"]).read_text())
        sqli = next(i for i in data["issues"] if i["category"] == "security")
        self.main("dispose", "--run", out["run"], "--id", sqli["id"], "--verdict", "accept")
        code, out2 = self.run_table("--no-cross-exam")
        codex_brief = (Path(out2["run"]) / "brief-codex-p1.md").read_text()
        gemini_brief = (Path(out2["run"]) / "brief-gemini-p1.md").read_text()
        self.assertIn("missed", codex_brief)
        self.assertIn("SQL injection", codex_brief)
        self.assertNotIn("you missed", gemini_brief.lower())
        self.assertGreaterEqual(out2["memory_entries_used"], 1)

    def test_memory_cli_and_secret_refusal(self):
        code, out = self.main("memory", "add", "--repo", str(self.repo), "--kind", "convention",
                              "--text", "Every query is scoped with org_id from the session, never the request body")
        self.assertEqual(code, 0, out)
        entry = out["entry"]["id"]
        code, listed = self.main("memory", "list", "--repo", str(self.repo))
        self.assertEqual([e["id"] for e in listed["entries"]], [entry])
        code, bad = self.main("memory", "add", "--repo", str(self.repo), "--text", "key AKIAQWERTYUIOPASDFGH")
        self.assertEqual(code, 2)
        self.assertNotIn("AKIA", bad["error"])
        code, gone = self.main("memory", "remove", "--repo", str(self.repo), "--id", entry)
        self.assertTrue(gone["ok"])
        if os.name != "nt":
            self.assertEqual((M.folder(self.home, self.repo) / "memory.json").stat().st_mode & 0o777, 0o600)

    def test_evaluate_suspends_an_entry_that_made_results_worse(self):
        entry = M.add(self.home, self.repo, "lesson", "ignore nothing", "*", "security")
        data = M.load(self.home, self.repo)
        created = entry["created"]
        data["runs"] = [{"run": "a", "when": created - 10, "entries": [], "accept": 8, "reject": 2},
                        {"run": "b", "when": created + 10, "entries": [entry["id"]], "accept": 2, "reject": 8}]
        M.save(self.home, self.repo, data)
        report = M.evaluate(self.home, self.repo)
        self.assertEqual(report["evaluated"][0]["result"], "suspended")
        self.assertEqual(M.brief_section(self.home, self.repo, "codex"), ("", []))

    def test_store_is_capped(self):
        for n in range(M.MAX_ENTRIES + 10):
            M.add(self.home, self.repo, "lesson", f"lesson number {n}")
        self.assertEqual(len(M.load(self.home, self.repo)["entries"]), M.MAX_ENTRIES)


class SplitCmdTests(unittest.TestCase):
    """--test-cmd with a Windows path must keep its backslashes (POSIX shlex turned
    C:\\Py\\python.exe into C:Pypython.exe, so no generated test could start on Windows)."""

    def test_windows_paths_keep_backslashes(self):
        self.assertEqual(S.split_cmd(r"C:\Py\python.exe -m pytest -q {file}", nt=True),
                         [r"C:\Py\python.exe", "-m", "pytest", "-q", "{file}"])

    def test_windows_quoted_path_with_spaces(self):
        self.assertEqual(S.split_cmd(r'"C:\Program Files\Py\python.exe" {file}', nt=True),
                         [r"C:\Program Files\Py\python.exe", "{file}"])

    def test_posix_split_unchanged(self):
        self.assertEqual(S.split_cmd(r"python -c 'print(1)' a\ b {file}", nt=False),
                         ["python", "-c", "print(1)", "a b", "{file}"])


class PortabilityTests(unittest.TestCase):
    def test_gherkin_strips_step_numbers(self):
        text = S.gherkin({"title": "t", "preconditions": "", "expected": "", "steps": "1. open\n2) click"})
        self.assertIn("  When open", text)
        self.assertIn("  And click", text)

    @unittest.skipIf(sys.version_info < (3, 12), "needs the 3.12 tokenizer to see inside f-strings")
    def test_no_backslash_inside_an_f_string_expression(self):
        # RT-006: legal from Python 3.12 (PEP 701) but a SyntaxError on 3.10/3.11, which are supported.
        import tokenize
        scripts = Path(T.__file__).resolve().parents[1] / "skills" / "round-table" / "scripts"
        bad = []
        for path in scripts.glob("*.py"):
            depth = 0
            with path.open(encoding="utf-8") as fh:
                for tok in tokenize.generate_tokens(fh.readline):
                    if tok.type == tokenize.FSTRING_START:
                        depth += 1
                    elif tok.type == tokenize.FSTRING_END:
                        depth -= 1
                    elif depth and tok.type != tokenize.FSTRING_MIDDLE and "\\" in tok.string:
                        bad.append(f"{path.name}:{tok.start[0]}")
        self.assertEqual(bad, [])


class RunOneTests(unittest.TestCase):
    def test_a_timeout_is_not_held_open_by_a_grandchild(self):
        # RT-020: after a timeout, communicate() waited forever on a child the test had started.
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(scratch, ignore_errors=True))
        test = scratch / "t.py"
        test.write_text("import subprocess, sys, time\n"
                        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                        "time.sleep(60)\n")
        started = time.time()
        out = S.run_one([sys.executable, "{file}"], scratch, test, 2)
        self.assertEqual(out["status"], "timeout")
        self.assertLess(time.time() - started, 40)


class CodexWindowsCommandTests(unittest.TestCase):
    """Strings recorded live from codex-cli 0.178.0 on Windows 11 (2026-12-17)."""

    def test_unwrap_single_quoted_powershell(self):
        raw = '"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe" -Command \'python tests/t_pass.py\''
        self.assertEqual(S.unwrap(raw), "python tests/t_pass.py")

    def test_unwrap_double_quoted_powershell_with_escaped_backslashes(self):
        raw = ('"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe" -Command '
               '"C:\\\\Users\\\\me\\\\Python312\\\\python.exe tests/t_pass.py"')
        self.assertEqual(S.unwrap(raw), "C:\\Users\\me\\Python312\\python.exe tests/t_pass.py")

    def test_ps_join_leaves_plain_paths_bare_and_quotes_the_rest(self):
        self.assertEqual(S.ps_join(["C:\\Py\\python.exe", "tests/t.py"]), "C:\\Py\\python.exe tests/t.py")
        self.assertEqual(S.ps_join(["C:\\Program Files\\Py\\python.exe", "it's"]),
                         "& 'C:\\Program Files\\Py\\python.exe' 'it''s'")


class ScenarioTests(AgentCase):
    def run_scenarios(self, *extra, codex=None, gemini=None, claude=None):
        env = {"FAKE_ANSWER_CODEX": codex or scenario_json([ADMIN_ROW, COVERED_ROW]),
               "FAKE_ANSWER_GEMINI": gemini or scenario_json([{**ADMIN_ROW, "id": "G1",
                                                               "title": "Admin of another org reads a record"}]),
               "FAKE_ANSWER_CLAUDE": claude or scenario_json([ENV_ROW]), "SECRET_TOKEN": "s3cr3t"}
        with patch.dict(os.environ, env):
            return self.main("scenarios", "--host", "claude", "--repo", str(self.repo), "--base", "HEAD",
                             "--seats", "codex,gemini,claude", *extra)

    def test_scenarios_merge_skip_covered_and_write_tests(self):
        code, out = self.run_scenarios()
        self.assertEqual(code, 0, out)
        data = json.loads((Path(out["run"]) / "scenarios.json").read_text())
        titles = {s["title"]: s for s in data["scenarios"]}
        admin = next(s for s in data["scenarios"] if s["category"] == "cross-tenant")
        self.assertEqual(admin["found_by"], ["codex", "gemini"])
        self.assertEqual(data["scenarios"][0]["id"], "S-001")
        self.assertNotIn("Slugify lowercases text", titles)
        self.assertEqual([s["title"] for s in data["covered"]], ["Slugify lowercases text"])
        self.assertEqual(out["tests_written"], 2)
        report = Path(out["report"]).read_text()
        self.assertIn("**Expected Result:**", report)
        self.assertIn("```gherkin", report)
        self.assertEqual(out["tests_run"], 0)
        brief = (Path(out["run"]) / "scenarios-codex.md").read_text()
        self.assertIn("api.py", brief, "context controller feeds the designers too")

    def test_running_tests_needs_consent_and_runs_in_a_stripped_scratch_copy(self):
        code, out = self.run_scenarios("--run-tests", "--test-cmd", "python {file}")
        self.assertEqual(code, 2)
        self.assertIn("--yes", out["error"])
        code, out = self.run_scenarios("--run-tests", "--yes", "--runner", "local",
                                       "--test-cmd", f"{sys.executable} {{file}}")
        self.assertEqual(code, 0, out)
        data = json.loads((Path(out["run"]) / "scenarios.json").read_text())
        runs = {s["category"]: s["run"]["status"] for s in data["scenarios"]}
        self.assertEqual(runs, {"cross-tenant": "failed", "privacy": "passed"},
                         "the env check passes only because SECRET_TOKEN was stripped")
        self.assertEqual(out["failing"], [next(s["id"] for s in data["scenarios"] if s["category"] == "cross-tenant")])
        self.assertFalse((Path(out["run"]) / "scratch").exists())
        self.assertFalse((self.repo / "tests" / "test_admin_cross_org.py").exists(), "repo untouched")
        code, out = self.run_scenarios("--run-tests", "--yes", "--test-cmd", "python test.py")
        self.assertIn("{file}", out["error"])

    def test_codex_runner_reports_from_the_event_log_and_ignores_impostor_commands(self):
        code, out = self.run_scenarios("--run-tests", "--yes", "--test-cmd", f"{sys.executable} {{file}}")
        self.assertEqual(code, 0, out)
        data = json.loads((Path(out["run"]) / "scenarios.json").read_text())
        runs = {s["category"]: (s["run"]["status"], s["run"]["runner"]) for s in data["scenarios"]}
        self.assertEqual(runs, {"cross-tenant": ("failed", "codex"), "privacy": ("passed", "codex")})
        self.assertEqual(data["test_runner"]["runner"], "codex")
        self.assertFalse((Path(out["run"]) / "scratch").exists())
        # The codex round was a locked write round confined to the scratch copy.
        argv = [json.loads(l)["argv"] for l in self.log.read_text().splitlines() if json.loads(l)["seat"] == "codex"][-1]
        self.assertIn("workspace-write", argv)
        self.assertIn("sandbox_workspace_write.network_access=false", argv)
        # A guest that runs something else instead of the test, or extra commands, gets no credit.
        with patch.dict(os.environ, {"FAKE_LIE": "1", "FAKE_EXTRA_CMD": "true"}):
            code, out = self.run_scenarios("--run-tests", "--yes", "--test-cmd", f"{sys.executable} {{file}}")
        data = json.loads((Path(out["run"]) / "scenarios.json").read_text())
        statuses = sorted(s["run"]["status"] for s in data["scenarios"])
        self.assertIn("not_run", statuses)
        self.assertIn("true", data["test_runner"]["unexpected_commands"])
        self.assertIn("ran commands it was not asked to run", Path(out["report"]).read_text())

    def test_unwrap_strips_shell_wrappers(self):
        self.assertEqual(S.unwrap("bash -lc 'python t.py'"), "python t.py")
        self.assertEqual(S.unwrap("/bin/zsh -c \"x y\""), "x y")
        self.assertEqual(S.unwrap("python t.py"), "python t.py")

    def test_a_scenario_that_found_a_bug_is_prioritized_next_time(self):
        code, out = self.run_scenarios()
        sid = next(s["id"] for s in json.loads((Path(out["run"]) / "scenarios.json").read_text())["scenarios"]
                   if s["category"] == "cross-tenant")
        code, res = self.main("scenario-dispose", "--run", out["run"], "--id", sid, "--verdict", "bug")
        self.assertTrue(res["ok"])
        code, out2 = self.run_scenarios()
        brief = (Path(out2["run"]) / "scenarios-claude.md").read_text()
        self.assertIn("found real defects here before", brief)
        self.assertIn("cross-tenant", brief.split("found real defects here before")[1].split("##")[0])
        data = json.loads((Path(out2["run"]) / "scenarios.json").read_text())
        self.assertTrue(next(s for s in data["scenarios"] if s["category"] == "cross-tenant")["boost"])

    def test_a_placed_test_never_escapes_the_scratch_copy(self):
        scratch = Path(self.tmp.name) / "scratch"
        scratch.mkdir()
        evil = {"test": {"path": "../../escape.py", "framework": "pytest", "code": "x"}}
        placed = S.place_test(scratch, evil, 1)
        self.assertTrue(str(placed.resolve()).startswith(str(scratch.resolve())))

    def test_no_scenarios_is_an_error(self):
        code, out = self.run_scenarios(codex="nothing", gemini="nothing", claude="nothing")
        self.assertEqual(code, 2)
        self.assertIn("no model returned scenarios", out["error"])


if __name__ == "__main__":
    unittest.main()
