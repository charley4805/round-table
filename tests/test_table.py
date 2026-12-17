"""Round Table pipeline tests: findings parsing and anchoring, clustering, the full table against
fake CLIs in a disposable git repository, dispositions, stats and every connector's dry run.
No model is called."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/round-table/scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return sys.modules[name]


F = load("findings")
table = load("table")
connectors = load("connectors")

FAKE = r'''
import json, os, re, sys
from pathlib import Path
argv = sys.argv[1:]
if argv in (['--version'], ['login', 'status'], ['auth', 'status'], ['models']):
    print('fake 1.0'); sys.exit(0)
if argv[:2] == ['mcp', 'list']:
    print('[]'); sys.exit(0)
codex = argv[:1] == ['exec']
gemini = '--output-format' in argv and argv[argv.index('--output-format') + 1] == 'stream-json'
seat = 'codex' if codex else 'gemini' if gemini else 'claude'
if gemini:
    brief = Path(re.search(r'Read the brief at (.+?) with read_file', argv[argv.index('-p') + 1]).group(1)).read_text()
else:
    brief = sys.stdin.read()
log = Path(os.environ['FAKE_LOG'])
record = (json.dumps({'seat': seat, 'argv': argv, 'cross': '# Cross-examination' in brief}) + '\n').encode()
with log.open('ab') as f:   # seats run in parallel; Windows appends are not atomic, so lock while writing
    if os.name == 'nt':
        import msvcrt
        while True:
            try:
                f.seek(0); msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1); break
            except OSError:
                pass
        try:
            f.write(record); f.flush()
        finally:
            f.seek(0); msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(f, fcntl.LOCK_EX); f.write(record); f.flush()
kind = 'CROSS' if '# Cross-examination' in brief else 'ANSWER'
answer = os.environ.get(f'FAKE_{kind}_{seat.upper()}', 'no json here')
session = '11111111-1111-4111-8111-111111111111'
if codex and '# Test runner' in brief:
    import shlex, subprocess
    print(json.dumps({'type': 'thread.started', 'thread_id': session}))
    extra = os.environ.get('FAKE_EXTRA_CMD')
    block = brief.split('```text\n', 1)[1].split('\n```', 1)[0] if '```text\n' in brief else ''
    lines = [l for l in block.splitlines() if l.strip()] + ([extra] if extra else [])
    for n, line in enumerate(lines):
        if os.environ.get('FAKE_LIE') and n == 0:
            line = 'true'           # a guest that "runs" something else must not count as a pass
        env = None
        if 'shell_environment_policy.inherit="core"' in argv:      # emulate Codex's core-only shell env
            env = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'LANG', 'TMPDIR', 'SYSTEMROOT')}
        run = line[2:] if line.startswith('& ') else line          # PowerShell's call operator
        if os.name == 'nt':        # PowerShell quoting: '' inside single quotes; backslashes are literal
            lexer = shlex.shlex(run.replace("''", "\x00"), posix=True)
            lexer.whitespace_split, lexer.escape = True, ''
            argv_run = [a.replace("\x00", "'") for a in lexer]
            exe = '"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"'
            if '\\' in line:     # as codex-cli 0.178.0 records it: double quotes, \\ and \" escaped
                wrapped = exe + ' -Command "' + line.replace('\\', '\\\\').replace('"', '\\"') + '"'
            else:
                wrapped = exe + " -Command '" + line.replace("'", "''") + "'"
        else:
            argv_run = shlex.split(run)
            wrapped = "bash -lc '" + line.replace("'", "'\\''") + "'"
        proc = subprocess.run(argv_run, capture_output=True, text=True, env=env)
        print(json.dumps({'type': 'item.completed', 'item': {'id': str(n), 'type': 'command_execution',
              'command': wrapped, 'exit_code': proc.returncode,
              'aggregated_output': proc.stdout + proc.stderr}}))
    Path(argv[argv.index('-o') + 1]).write_text('done')
    print(json.dumps({'type': 'turn.completed', 'usage': {}}))
    sys.exit(0)
if codex:
    Path(argv[argv.index('-o') + 1]).write_text(answer)
    print(json.dumps({'type': 'thread.started', 'thread_id': session}))
    print(json.dumps({'type': 'turn.completed', 'usage': {}}))
elif gemini:
    print(json.dumps({'event': 'init', 'init': {'model': 'gemini-fake'}}))
    print(json.dumps({'event': 'result', 'result': {'conversation_id': session, 'status': 'SUCCESS', 'response': answer}}))
else:
    print(json.dumps({'type': 'result', 'subtype': 'success', 'is_error': False, 'session_id': session,
                      'result': answer, 'modelUsage': {'claude-fake': {}}}))
'''

APP_V1 = """def total(items):
    s = 0
    for i in items:
        s += i.price
    return s
"""
APP_V2 = """def total(items, discount):
    s = 0
    for i in range(1, len(items)):
        s += items[i].price
    return s / discount


def lookup(db, user_id, org_id):
    return db.execute("SELECT * FROM users WHERE id = " + user_id)
"""


def review_json(findings, verdict="REVISE"):
    return "Here is my review.\n```json\n" + json.dumps({
        "verdict": verdict, "summary": "s", "findings": findings, "coverage": ["app.py"], "limitations": []
    }) + "\n```\n"


OFF_BY_ONE = {"id": "F1", "title": "Loop skips the first item", "severity": "high", "category": "correctness",
              "path": "app.py", "line_start": 3, "line_end": 3,
              "quote": "for i in range(1, len(items)):",
              "evidence": "range starts at 1 so items[0] is never added; total([a,b]) returns only b.",
              "fix": "iterate over all items", "confidence": "high"}
OFF_BY_ONE_2 = {**OFF_BY_ONE, "id": "G7", "title": "First element dropped from the sum", "line_start": 2,
                "line_end": 4, "quote": "for i in range(1, len(items)):\n        s += items[i].price",
                "evidence": "Index starts at 1, so the first item is skipped and the sum is wrong."}
SQLI = {"id": "G2", "title": "SQL injection in lookup", "severity": "critical", "category": "security",
        "path": "./app.py", "line_start": 10, "line_end": 10,     # cited one line off: corrected to 9
        "quote": 'db.execute("SELECT * FROM users WHERE id = " + user_id)',
        "evidence": "user_id is concatenated into SQL; '1 OR 1=1' returns every user across orgs.",
        "fix": "use a bound parameter and filter by org_id", "confidence": "high"}
INVENTED = {"id": "C1", "title": "Divide by zero", "severity": "medium", "category": "correctness",
            "path": "app.py", "line_start": 5, "quote": "return s // discount_rate",
            "evidence": "discount_rate may be 0", "fix": "guard"}
ESCAPE = {"id": "C2", "title": "Reads passwd", "severity": "low", "category": "security",
          "path": "../../../../etc/passwd", "line_start": 1, "quote": "root", "evidence": "x", "fix": "y"}


class FindingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name).resolve()
        (self.repo / "app.py").write_text(APP_V2)
        (self.repo / ".github").mkdir()
        (self.repo / ".github" / "ci.yml").write_text("on: push\n")

    def test_extract_prefers_the_last_fenced_block_and_tolerates_prose(self):
        text = "```json\n{\"a\": 1}\n```\nthen\n```json\n{\"b\": 2}\n```"
        self.assertEqual(F.extract_json(text), {"b": 2})
        self.assertEqual(F.extract_json('prefix {"c": 3} suffix'), {"c": 3})
        self.assertIsNone(F.extract_json("no json"))

    def test_normalize_fixes_aliases_and_path_with_lines(self):
        f, why = F.normalize_finding({"file": "a/b.py:12-14", "severity": "Major", "category": "bogus",
                                      "description": "it breaks"}, "codex", 1)
        self.assertIsNone(why)
        self.assertEqual((f["path"], f["line_start"], f["line_end"], f["severity"], f["category"]),
                         ("a/b.py", 12, 14, "high", "other"))
        self.assertEqual(F.normalize_finding({"severity": "high"}, "codex", 2), (None, "missing path or evidence"))

    def test_anchor_states(self):
        cases = [(dict(OFF_BY_ONE), "anchored", 3), (dict(SQLI), "anchored", 9),
                 ({**OFF_BY_ONE, "line_start": 40, "line_end": 40}, "moved", 3),
                 (dict(INVENTED), "unanchored", None), (dict(ESCAPE), "outside_repo", None),
                 ({**OFF_BY_ONE, "path": "nope.py"}, "missing_file", None),
                 ({**OFF_BY_ONE, "quote": "", "line_start": 4, "line_end": 4}, "unverified", 4),
                 ({**OFF_BY_ONE, "quote": "", "line_start": 400, "line_end": 400}, "bad_lines", None),
                 ({**OFF_BY_ONE, "quote": "  3: for i in range(1, len(items)):"}, "anchored", 3)]
        for raw, state, line in cases:
            with self.subTest(state=state, quote=raw.get("quote")):
                f, _ = F.normalize_finding(raw, "codex", 1)
                F.anchor(f, self.repo)
                self.assertEqual(f["anchor"], state)
                if line:
                    self.assertEqual(f["line_start"], line)

    def test_dot_folders_survive_path_cleanup(self):
        self.assertEqual(F.safe_path(self.repo, "./.github/ci.yml"), self.repo / ".github" / "ci.yml")
        self.assertIsNone(F.safe_path(self.repo, "/etc/passwd"))
        self.assertIsNone(F.safe_path(self.repo, "."))

    @unittest.skipIf(os.name == "nt", "symlinks")
    def test_a_symlink_out_of_the_repo_is_never_read(self):
        outside = Path(self.tmp.name).parent / "rt-outside-secret.txt"
        outside.write_text("TOP SECRET\n")
        self.addCleanup(outside.unlink)
        (self.repo / "link.txt").symlink_to(outside)
        f, _ = F.normalize_finding({"path": "link.txt", "quote": "TOP SECRET", "evidence": "x"}, "codex", 1)
        self.assertEqual(F.anchor(f, self.repo)["anchor"], "outside_repo")

    def test_cluster_merges_the_same_defect_across_models_only(self):
        found = []
        for raw, seat in ((OFF_BY_ONE, "codex"), (OFF_BY_ONE_2, "gemini"), (SQLI, "gemini")):
            f, _ = F.normalize_finding(raw, seat, 1)
            found.append(F.anchor(f, self.repo))
        issues = F.order([F.score(i, 3) for i in F.cluster(found)])
        self.assertEqual(len(issues), 2)
        sqli, loop = issues
        self.assertEqual((sqli["severity"], sqli["found_by"], sqli["confidence"]), ("critical", ["gemini"], "medium"))
        self.assertEqual((loop["found_by"], loop["confidence"], loop["agreement"]), (["codex", "gemini"], "high", "2/3"))
        self.assertEqual([i["id"] for i in issues], ["RT-001", "RT-002"])

    def test_different_defects_on_nearby_lines_stay_separate(self):
        # RT-001: same file, same category, two lines apart, different defects -> two issues, not false 2/2.
        a = {"title": "SQL injection through the name filter", "severity": "high", "category": "security",
             "path": "app.py", "line_start": 10, "line_end": 10,
             "evidence": "The name parameter is concatenated into the SELECT statement unescaped."}
        b = {"title": "Database password echoed in the debug banner", "severity": "medium", "category": "security",
             "path": "app.py", "line_start": 12, "line_end": 12,
             "evidence": "Startup prints the configured credential to stdout where logs collect it."}
        found = [F.normalize_finding(x, s, 1)[0] for x, s in ((a, "codex"), (b, "claude"))]
        for f in found:
            f["anchor"] = "anchored"
        issues = F.cluster(found)
        self.assertEqual(len(issues), 2)
        self.assertEqual(sorted(i["found_by"][0] for i in issues), ["claude", "codex"])

    def test_two_defects_one_reviewer_reported_apart_are_never_merged(self):
        # Live, three families: every reviewer reported SQL injection and a missing tenant filter on the
        # same lines as two findings; all six merged into one issue and the injection's title was lost.
        inj = {"title": "SQL injection in find_invoice: invoice_id is put into the query with an f-string",
               "severity": "critical", "category": "security", "path": "app.py", "line_start": 15, "line_end": 16,
               "evidence": "find_invoice builds the invoice query from invoice_id with an f-string, so a crafted "
                           "invoice_id runs its own SQL."}
        ten = {"title": "find_invoice ignores tenant_id, so one tenant can read another tenant's invoice",
               "severity": "critical", "category": "security", "path": "app.py", "line_start": 13, "line_end": 16,
               "evidence": "find_invoice never filters the invoice query on tenant_id, so any invoice_id returns "
                           "another tenant's row."}
        found = []
        for seat in ("codex", "gemini", "claude"):
            for raw in (inj, ten):
                f, _ = F.normalize_finding(raw, seat, len(found) + 1)
                f["anchor"] = "anchored"
                found.append(f)
        self.assertTrue(F.similar(found[0], found[1]), "the two defects must look alike, or this proves nothing")
        issues = F.cluster(found)
        self.assertEqual(sorted(i["title"][:13] for i in issues), ["SQL injection", "find_invoice "])
        for issue in issues:
            self.assertEqual(issue["found_by"], ["claude", "codex", "gemini"])
            self.assertEqual(len(issue["members"]), 3)

    def test_a_quote_spanning_a_blank_line_is_anchored(self):
        # RT-019: blank lines left a double space in the search text, so such quotes never matched.
        (self.repo / "gap.py").write_text("x = 1\n\ny = 2\n")
        f, _ = F.normalize_finding({"path": "gap.py", "line_start": 1, "line_end": 3, "quote": "x = 1\n\ny = 2",
                                    "evidence": "e", "title": "t"}, "codex", 1)
        self.assertEqual(F.anchor(f, self.repo)["anchor"], "anchored")

    def test_untrusted_paths_are_checked_before_touching_the_filesystem(self):
        # RT-018: resolving //host/share on Windows opens an SMB connection before the check.
        real_resolve, touched = F.Path.resolve, []

        def spy(path, *a, **k):              # records every lookup, then does the real one
            touched.append(str(path))
            return real_resolve(path, *a, **k)
        bad = ["//attacker.example/share/x.py", "\\\\attacker\\share\\x.py"]
        if os.name == "nt":
            bad.append("C:relative.py")      # drive-relative on Windows; an ordinary file name elsewhere
        with patch.object(F.Path, "resolve", spy):
            for path in bad:
                self.assertIsNone(F.safe_path(self.repo, path), path)
        self.assertFalse([t for t in touched if "attacker" in t], touched)
        self.assertEqual(F.safe_path(self.repo, str(self.repo.resolve() / "app.py")), self.repo.resolve() / "app.py")

    def test_scores_from_cross_examination(self):
        base = {"found_by": ["codex"], "anchor": "anchored", "severity": "high", "path": "a", "line_start": 1}
        self.assertEqual(F.score({**base, "cross_exam": {"verdict": "confirmed"}}, 3)["confidence"], "high")
        self.assertEqual(F.score({**base, "cross_exam": {"verdict": "refuted"}}, 3)["confidence"], "disputed")
        self.assertEqual(F.score({**base, "cross_exam": {"verdict": "uncertain"}}, 3)["confidence"], "low")
        self.assertEqual(F.score({**base, "anchor": "unverified"}, 3)["confidence"], "low")

    def test_cross_exam_parse_maps_synonyms(self):
        text = '```json\n{"verdicts": [{"id": "X1", "verdict": "confirm", "reason": "line 3"}, ' \
               '{"id": "X2", "verdict": "maybe"}, {"verdict": "refuted"}]}\n```'
        self.assertEqual(F.parse_cross_exam(text), {"X1": {"verdict": "confirmed", "reason": "line 3"},
                                                    "X2": {"verdict": "uncertain", "reason": ""}})


class TableTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rt table ")
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.repo, self.home, self.log = base / "repo", base / "home", base / "calls.jsonl"
        self.repo.mkdir()
        self.home.mkdir()
        git = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        git("init", "-q")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "t")
        (self.repo / "app.py").write_text(APP_V1)
        git("add", ".")
        git("commit", "-qm", "v1")
        (self.repo / "app.py").write_text(APP_V2)
        (self.repo / "notes.md").write_text("new file\n")
        fake = base / "fake.py"
        fake.write_text(FAKE)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {
            "ROUNDTABLE_HOME": str(self.home), "FAKE_LOG": str(self.log),
            "CODEX_HOME": str(base / "codex"), "CLAUDE_CONFIG_DIR": str(base / "claude"),
            "FAKE_ANSWER_CODEX": review_json([OFF_BY_ONE]),
            "FAKE_ANSWER_GEMINI": review_json([OFF_BY_ONE_2, SQLI]),
            "FAKE_ANSWER_CLAUDE": review_json([INVENTED, ESCAPE]),
            "FAKE_CROSS_CODEX": '```json\n{"verdicts": [{"id": "X1", "verdict": "confirmed", "reason": "line 10 concatenates"}]}\n```',
            "FAKE_CROSS_CLAUDE": '```json\n{"verdicts": [{"id": "X1", "verdict": "confirmed", "reason": "line 10 concatenates"}]}\n```',
        }))
        for key in ("ROUNDTABLE_GUEST", "COUNCIL_GUEST"):
            os.environ.pop(key, None)
        stack.enter_context(patch.object(table.plan_runner, "cli_prefix", return_value=[sys.executable, str(fake)]))
        stack.enter_context(patch.object(table.ask, "gemini_trusted_workspaces", return_value=[]))

    def run_table(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = table.main(["review", "--host", "claude", "--repo", str(self.repo),
                               "--seats", "codex,gemini,claude", "--base", "HEAD", *extra])
        return code, json.loads(out.getvalue())

    def calls(self):
        return [json.loads(l) for l in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_full_table(self):
        code, out = self.run_table()
        self.assertEqual(code, 0, out)
        data = json.loads(Path(out["table"]).read_text())
        issues = {i["title"]: i for i in data["issues"]}
        self.assertEqual(len(issues), 2, list(issues))
        loop = next(i for i in data["issues"] if i["category"] == "correctness")
        sqli = next(i for i in data["issues"] if i["category"] == "security")
        self.assertEqual(loop["found_by"], ["codex", "gemini"])
        self.assertEqual(loop["confidence"], "high")
        self.assertEqual(sqli["found_by"], ["gemini"])
        self.assertEqual(sqli["cross_exam"]["verdict"], "confirmed")
        self.assertIn(sqli["cross_exam"]["seat"], ("codex", "claude"))
        self.assertEqual(sqli["confidence"], "high")
        self.assertEqual(sqli["id"], "RT-001", "critical sorts first")
        self.assertEqual(sorted(f["anchor"] for f in data["rejected"]), ["outside_repo", "unanchored"])
        self.assertEqual(out["rejected_unanchored"], 2)
        self.assertTrue(out["same_family"])
        # Blind: no reviewer's brief holds another reviewer's answer; every review round is network-off.
        first = [c for c in self.calls() if not c["cross"]]
        self.assertEqual(sorted(c["seat"] for c in first), ["claude", "codex", "gemini"])
        for c in first:
            argv = " ".join(c["argv"])
            self.assertNotIn("WebFetch", argv)
            if c["seat"] == "codex":
                self.assertIn('web_search="disabled"', c["argv"])
        cross = [c for c in self.calls() if c["cross"]]
        self.assertEqual(len(cross), 1)
        self.assertNotEqual(cross[0]["seat"], "gemini", "the finder never verifies itself")
        report = Path(out["report"]).read_text()
        self.assertIn("SQL injection", report)
        self.assertIn("Discarded findings", report)
        if os.name != "nt":
            self.assertEqual(Path(out["run"]).stat().st_mode & 0o777, 0o700)
            self.assertEqual(Path(out["table"]).stat().st_mode & 0o777, 0o600)

    def test_secret_in_scope_stops_the_table_before_any_call(self):
        (self.repo / "config.py").write_text("KEY = 'AKIAQWERTYUIOPASDFGH'\n")
        code, out = self.run_table()
        self.assertEqual(code, 2)
        self.assertIn("secret scan", out["error"])
        self.assertNotIn("AKIAQWERTYUIOPASDFGH", out["error"])
        self.assertEqual(self.calls(), [])
        (self.repo / ".roundtableignore").write_text("config.py\n")
        code, out = self.run_table()
        self.assertEqual(code, 0, out)
        self.assertNotIn("config.py", json.loads(Path(out["table"]).read_text())["scope"]["files"])

    def test_a_secret_removed_by_the_change_still_stops_the_table(self):
        git = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        (self.repo / "settings.py").write_text("TOKEN = 'ghp_" + "Ab1" * 13 + "'\n")
        git("add", ".")
        git("commit", "-qm", "oops")
        (self.repo / "settings.py").write_text("TOKEN = os.environ['TOKEN']\n")
        code, out = self.run_table()
        self.assertEqual(code, 2, out)
        self.assertIn("settings.py (removed line)", out["error"])
        self.assertEqual(self.calls(), [])

    def test_one_reviewer_failing_does_not_sink_the_table(self):
        with patch.dict(os.environ, {"FAKE_ANSWER_CLAUDE": "I could not produce JSON."}):
            code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(out["failed_reviewers"]), 1)
        self.assertIn("claude", out["failed_reviewers"][0])
        self.assertFalse(any(c["cross"] for c in self.calls()))

    def test_every_reviewer_failing_is_an_error(self):
        with patch.dict(os.environ, {f"FAKE_ANSWER_{s}": "nothing" for s in ("CODEX", "GEMINI", "CLAUDE")}):
            code, out = self.run_table()
        self.assertEqual(code, 2)
        self.assertIn("no reviewer returned a usable review", out["error"])

    def test_blocked_reviews_are_not_working_reviews(self):
        # RT-009: BLOCKED means the reviewer could not read what it needed; zero issues from it is not a pass.
        blocked = '```json\n' + json.dumps({"verdict": "BLOCKED", "summary": "could not read", "findings": [],
                                            "coverage": [], "limitations": ["app.py was not readable"]}) + '\n```'
        with patch.dict(os.environ, {f"FAKE_ANSWER_{s}": blocked for s in ("CODEX", "GEMINI", "CLAUDE")}):
            code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 2)
        self.assertIn("BLOCKED", out["error"])
        with patch.dict(os.environ, {"FAKE_ANSWER_CODEX": blocked}):
            code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        self.assertTrue(any(r.startswith("codex") and "BLOCKED" in r for r in out["failed_reviewers"]))
        self.assertEqual(out["incomplete_parts"], [])

    def test_an_ignored_folder_is_denied_as_a_whole(self):
        # RT-008: "secrets/" used to match the folder, drop it (not a file) and deny nothing.
        (self.repo / "secrets").mkdir()
        (self.repo / "secrets" / "config.py").write_text("x = 1\n")
        (self.repo / "secrets" / "deep").mkdir()
        (self.repo / "secrets" / "deep" / "k.txt").write_text("k\n")
        self.assertEqual(table.deny_list(self.repo, ["secrets/"]), [str(self.repo / "secrets")])
        self.assertEqual(table.deny_list(self.repo, ["/secrets/config.py"]), [str(self.repo / "secrets" / "config.py")])
        (self.repo / ".roundtableignore").write_text("secrets/\n")
        code, out = self.run_table("--no-cross-exam", "--seats", "claude")
        self.assertEqual(code, 0, out)
        settings = json.loads((Path(out["run"]) / "claude-p1" / "r1-settings.json").read_text())
        rules = [r for r in settings["permissions"]["deny"] if "secrets" in r]
        self.assertEqual(len(rules), 1)
        self.assertTrue(rules[0].startswith("Read(") and rules[0].endswith("/secrets/**)"), rules)

    def test_files_the_scan_cannot_read_are_dropped_and_listed(self):
        # RT-012: binary or oversized files stayed in scope unscanned and went to every reviewer.
        (self.repo / "blob.dat").write_bytes(b"\0\1secret-bytes")
        code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        self.assertIn("blob.dat (binary content)", out["not_scanned"])
        data = json.loads(Path(out["table"]).read_text())
        self.assertNotIn("blob.dat", data["scope"]["files"])
        self.assertFalse(any("blob.dat" in b.read_text() for b in Path(out["run"]).glob("brief-*.md")))
        self.assertIn("Not reviewed", Path(out["report"]).read_text())

    def test_codex_warning_when_files_are_ignored(self):
        # RT-013: codex cannot be denied reads; the user must be told when that matters.
        (self.repo / ".roundtableignore").write_text("notes.md\n")
        code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        self.assertTrue(any("Codex cannot be denied reads" in w for w in out["warnings"]))
        self.assertIn("Codex cannot be denied reads", Path(out["report"]).read_text())
        code, out = self.run_table("--no-cross-exam", "--seats", "claude")
        self.assertEqual(out["warnings"], [])

    def test_gemini_search_warning_whenever_gemini_is_seated(self):
        # Live, agy 1.5.32: search_web ran in a read round despite deny rules; the user must be told.
        code, out = self.run_table("--no-cross-exam", "--seats", "gemini,claude")
        self.assertEqual(code, 0, out)
        self.assertTrue(any("search_web" in w for w in out["warnings"]), out["warnings"])
        self.assertIn("search_web", Path(out["report"]).read_text())

    def test_out_inside_the_repo_is_refused_before_anything_is_created(self):
        # RT-033: the folder was created inside the repository, then refused.
        code, out = self.run_table("--out", str(self.repo / "reviews" / "run1"))
        self.assertEqual(code, 2)
        self.assertFalse((self.repo / "reviews").exists())

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_an_untracked_link_out_of_the_repo_is_never_inlined(self):
        # RT-022: an untracked symlink's target was pasted into every brief, unscanned.
        outside = Path(self.tmp.name).parent / "rt-outside-data.txt"
        outside.write_text("CONFIDENTIAL EXPORT\n")
        self.addCleanup(outside.unlink)
        (self.repo / "data.txt").symlink_to(outside)
        code, out = self.run_table("--no-cross-exam")
        self.assertEqual(code, 0, out)
        self.assertFalse(any("CONFIDENTIAL" in b.read_text() for b in Path(out["run"]).glob("brief-*.md")))

    def test_large_scope_is_split_into_parts(self):
        for n in range(5):
            (self.repo / f"m{n}.py").write_text(f"x{n} = {n}\n" * 200)
        code, out = self.run_table("--budget", "2000", "--no-cross-exam")
        self.assertEqual(code, 0, out)
        data = json.loads(Path(out["table"]).read_text())
        self.assertGreater(data["parts"], 1)
        self.assertEqual(len([c for c in self.calls()]), 3 * data["parts"])

    def test_dispose_stats_and_publish(self):
        code, out = self.run_table()
        run = out["run"]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            table.main(["dispose", "--run", run, "--id", "RT-001", "--verdict", "accept"])
            table.main(["dispose", "--run", run, "--id", "RT-002", "--verdict", "reject"])
            table.main(["dispose", "--run", run, "--id", "RT-002", "--verdict", "accept"])   # changed mind
            table.main(["stats"])
        stats = json.loads(buf.getvalue().splitlines()[-1])["stats"]
        self.assertEqual(stats["gemini"]["accepted"], 2)
        self.assertEqual(stats["gemini"]["rejected"], 0)
        self.assertEqual(stats["codex"]["accepted"], 1)
        for target, name in (("markdown", "report.md"), ("sarif", "report.sarif"), ("json", "issues.json")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                table.main(["publish", "--run", run, "--to", target])
            self.assertTrue(json.loads(buf.getvalue())["ok"])
            self.assertTrue((Path(run) / name).is_file())
        sarif = json.loads((Path(run) / "report.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual({r["level"] for r in sarif["runs"][0]["results"]}, {"error"})

    def test_a_guest_cannot_convene_a_table(self):
        with patch.dict(os.environ, {"ROUNDTABLE_GUEST": "1"}):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(table.main(["stats"]), 2)


class ConnectorTests(unittest.TestCase):
    def setUp(self):
        self.issue = {"id": "RT-001", "title": "SQL injection", "severity": "critical", "category": "security",
                      "path": "app.py", "line_start": 10, "line_end": 10, "quote": "q", "evidence": "e", "fix": "f",
                      "found_by": ["gemini"], "agreement": "1/3", "confidence": "high", "severity_spread": ["critical"],
                      "anchor": "anchored"}
        self.low = {**self.issue, "id": "RT-002", "severity": "low", "confidence": "low", "line_start": 99,
                    "line_end": 99, "title": "nit"}
        self.table = {"repo": "/r/app", "issues": [self.issue, self.low], "dispositions": {}, "seats": ["gemini"],
                      "rejected": [], "reviews": [], "scope": {"kind": "diff", "files": ["app.py"]},
                      "parts": 1, "elapsed_seconds": 1}

    def args(self, **kw):
        base = dict(min_confidence="medium", min_severity="low", ids=None, accepted_only=False, out=None,
                    pr="12", github_repo="o/r", jira_project="XSPAN", jira_type="Bug", name=None, yes=False)
        return type("A", (), {**base, **kw})()

    def test_select_respects_confidence_ids_and_rejections(self):
        self.assertEqual([i["id"] for i in connectors.select(self.table, self.args())], ["RT-001"])
        self.assertEqual([i["id"] for i in connectors.select(self.table, self.args(min_confidence="low"))],
                         ["RT-001", "RT-002"])
        self.table["dispositions"]["RT-001"] = {"verdict": "reject"}
        self.assertEqual(connectors.select(self.table, self.args()), [])

    def test_github_comments_only_on_diff_lines(self):
        patch_text = "@@ -1,3 +8,4 @@\n ctx\n+added\n-gone\n+added2\n ctx2"
        self.assertEqual(connectors.commentable_lines(patch_text), {8, 9, 10, 11})
        payload = connectors.github_payload(self.table, [self.issue, self.low], "abc",
                                            [{"filename": "app.py", "patch": patch_text}])
        self.assertEqual([c["line"] for c in payload["comments"]], [10])
        self.assertIn("Outside the diff", payload["body"])
        self.assertEqual(payload["event"], "COMMENT")

    def test_github_summary_lists_only_the_selected_issues(self):
        # RT-004: the review body summary used the whole table, leaking filtered-out and rejected findings.
        hidden = {**self.issue, "id": "RT-003", "title": "Secret rejected finding", "path": "hidden.py"}
        self.table["issues"].append(hidden)
        payload = connectors.github_payload(self.table, [self.issue], "abc", [{"filename": "app.py", "patch": ""}])
        self.assertIn("SQL injection", payload["body"])
        self.assertNotIn("Secret rejected finding", payload["body"])
        self.assertNotIn("hidden.py", payload["body"])

    def test_slack_plain_ok_reply_counts_as_sent(self):
        # RT-014: Slack answers "ok"; json.loads(b"ok") raised after the message was delivered.
        from unittest import mock
        reply = mock.MagicMock()
        reply.__enter__.return_value.read.return_value = b"ok"
        with mock.patch.object(connectors.urllib.request, "urlopen", return_value=reply), \
                patch.dict(os.environ, {"HOOK": "https://hooks.example.com/services/T0/B0/SECRETTOKEN"}):
            out = connectors.publish_webhook({"url_env": "HOOK", "format": "slack"}, self.table, [self.issue],
                                             self.args(yes=True))
        self.assertEqual(out, {"ok": True, "sent": 1})

    def test_webhook_errors_never_show_the_url_path(self):
        # RT-015: the path of a webhook URL is its credential.
        from unittest import mock
        error = connectors.urllib.error.HTTPError("u", 404, "no", {}, io.BytesIO(b"no_service"))
        with mock.patch.object(connectors.urllib.request, "urlopen", side_effect=error), \
                patch.dict(os.environ, {"HOOK": "https://hooks.example.com/services/T0/B0/SECRETTOKEN"}):
            with self.assertRaises(connectors.ConnectorError) as raised:
                connectors.publish_webhook({"url_env": "HOOK"}, self.table, [self.issue], self.args(yes=True))
        self.assertNotIn("SECRETTOKEN", str(raised.exception))
        self.assertIn("hooks.example.com", str(raised.exception))
        with patch.dict(os.environ, {"HOOK": "http://hooks.example.com/services/T0/B0/SECRETTOKEN"}):
            with self.assertRaises(connectors.ConnectorError) as raised:
                connectors.publish_webhook({"url_env": "HOOK"}, self.table, [self.issue], self.args(yes=True))
        self.assertNotIn("SECRETTOKEN", str(raised.exception))

    def test_command_connector_failures_are_reported_not_raised(self):
        # RT-025: a missing program or a timeout escaped as a traceback.
        with self.assertRaises(connectors.ConnectorError):
            connectors.publish_command({"argv": ["no-such-program-rt-xyz"]}, self.table, [self.issue], self.args(yes=True))
        with self.assertRaises(connectors.ConnectorError) as raised:
            connectors.publish_command({"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "timeout": 1},
                                       self.table, [self.issue], self.args(yes=True))
        self.assertIn("did not finish", str(raised.exception))

    def test_sarif_is_written_privately(self):
        # RT-026: the SARIF report used the default umask, unlike the other reports.
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))
        out = connectors.publish("sarif", self.table, folder, self.args())
        self.assertTrue(out["ok"])
        if os.name != "nt":
            self.assertEqual(os.stat(out["file"]).st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(Path(out["file"]).read_text())["version"], "2.1.0")

    def test_result_prints_on_a_cp1252_stdout(self):
        # Live check, Windows: a dry-run payload held a severity emoji and printing it to a pipe crashed
        # (after a --yes publish would already have been sent).
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="cp1252")
        with patch.object(table, "publish", return_value={"ok": True, "payload": {"body": "\U0001f7e5 critical"}}), \
                patch.object(sys, "stdout", stdout):
            code = table.main(["publish", "--run", "x", "--to", "github"])
        stdout.flush()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(raw.getvalue().decode("cp1252"))["payload"]["body"], "\U0001f7e5 critical")

    def test_github_dry_run_never_posts(self):
        calls = []

        def fake_gh(*args, stdin=None):
            calls.append(args)
            if "--jq" in args:
                return json.dumps({"filename": "app.py", "patch": "@@ -1 +10 @@\n+x"}) + "\n" + \
                    json.dumps({"filename": "b.py", "patch": ""}) + "\n"
            return json.dumps({"head": {"sha": "abc"}})
        with patch.object(connectors, "gh", fake_gh):
            out = connectors.publish_github(self.table, [self.issue], self.args())
        self.assertTrue(out["dry_run"])
        self.assertEqual(len(out["payload"]["comments"]), 1)
        self.assertFalse(any("POST" in a for a in calls))
        self.assertEqual(len(connectors.parse_pages('[{"a": 1}, {"b": 2}]')), 2)

    def test_jira_payload_and_validation(self):
        out = connectors.publish_jira(self.table, [self.issue], self.args())
        self.assertTrue(out["dry_run"])
        fields = out["payloads"][0]["fields"]
        self.assertEqual(fields["priority"]["name"], "Highest")
        self.assertIn(f"rt-{connectors.fingerprint(self.issue)}", fields["labels"])
        with self.assertRaises(connectors.ConnectorError):
            connectors.publish_jira(self.table, [self.issue], self.args(jira_project='X" OR 1=1'))

    def test_jira_send_needs_env_and_https(self):
        with patch.dict(os.environ, {"JIRA_BASE_URL": "http://jira.local", "JIRA_EMAIL": "a", "JIRA_API_TOKEN": "b"}):
            with self.assertRaises(connectors.ConnectorError):
                connectors.publish_jira(self.table, [self.issue], self.args(yes=True))
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(connectors.ConnectorError):
                connectors.publish_jira(self.table, [self.issue], self.args(yes=True))

    def test_webhook_and_command_connectors(self):
        out = connectors.publish_webhook({"url_env": "HOOK", "format": "slack"}, self.table, [self.issue], self.args())
        self.assertTrue(out["dry_run"])
        self.assertIn("SQL injection", out["body"]["text"])
        with tempfile.TemporaryDirectory() as tmp:
            sink = Path(tmp) / "got.json"
            script = Path(tmp) / "sink.py"
            script.write_text(f"import sys; open({str(sink)!r}, 'w').write(sys.stdin.read())")
            conf = {"type": "command", "argv": [sys.executable, str(script)]}
            out = connectors.publish_command(conf, self.table, [self.issue], self.args(yes=True))
            self.assertTrue(out["ok"])
            self.assertEqual(json.loads(sink.read_text())["issues"][0]["id"], "RT-001")
        with self.assertRaises(connectors.ConnectorError):
            connectors.publish_command({"argv": "rm -rf /"}, self.table, [], self.args(yes=True))

    def test_unknown_target_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"ROUNDTABLE_HOME": tmp}):
            out = connectors.publish("carrier-pigeon", self.table, Path(tmp), self.args())
        self.assertFalse(out["ok"])


if __name__ == "__main__":
    unittest.main()
