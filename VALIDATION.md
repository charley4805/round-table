# Validation — Round Table 1.0.0

## Automated (no model calls)

`python -m unittest discover -s tests` drives every runner against fake CLIs and disposable git repositories. 156 tests are inherited from Council 3.0 (e254e9c), some updated for the stricter behavior below; the rest are new:

| Area | What the new tests cover |
|---|---|
| Network policy | Read rounds: Claude has no WebSearch/WebFetch, Gemini denies `read_url(*)`, Codex gets `web_search="disabled"`; `--research` turns each back on; runner.py reviews and builds also switch off Codex web search |
| Egress | A brief holding an AWS key is refused before any CLI starts, with the value redacted in the error; `--allow-secrets` overrides; a secret in table scope stops the table before any call; `.roundtableignore` removes the file from scope; `--deny-read` reaches Claude and Gemini file rules |
| Notes | Viewer notes are HMAC-signed; unsigned and tampered inbox files are delivered marked `[UNVERIFIED NOTE`; signatures move to `seen/` with their note |
| Viewer | `GET /api/*` without the token is 403 |
| Storage | Home and run folders `0700`, `table.json` and the probe cache `0600`; retention purge removes only old, unlocked records, never `keys/`, and runs at most daily |
| Findings | JSON extraction, alias normalization, `path:12-14` parsing, all seven anchor states, line-number-prefixed quotes, `.github/` paths, absolute and `../` paths refused, a symlink out of the repo never read |
| Table | Full run with three fake families: a shared finding merges to `found_by: [codex, gemini]`, `high`; a single-source critical is cross-examined by a different family and confirmed; an invented quote and a path escape are discarded; reviews are blind and network-off; one reviewer failing does not sink the table; all failing is an error; large scope splits into parts (seats × parts calls) |
| Learning | `dispose` changing its mind moves the count rather than double-counting; `stats` per seat and category |
| Connectors | Markdown, SARIF 2.1.0, JSON; GitHub inline comments only on diff lines (hunk math tested), dry run never posts; Jira payload, project-key injection refused, http and missing env refused; webhook Slack body; command connector runs without a shell and receives JSON on stdin |
| Context controller | Callers of a touched symbol are added (and unrelated files are not), even when the hunk header names no function; the repo map is cached by content (no re-analysis of unchanged files); every seat gets identical context; risky files lead the brief; ignored files are never added |
| Memory agent | A rejection with a note sets aside the same single-family finding next run and reaches briefs framed as data; two families finding it overrides the old rejection; `--no-memory` disables it; an accept becomes a blind spot only for the families that missed it; secrets refused; store capped at 60; `evaluate` suspends an entry whose runs lost precision; memory file 0600 |
| Test-case agent | Duplicates across families merge; a scenario an existing test covers is set aside (identifier splitting); report in Scenario/Preconditions/Steps/Expected format with Gherkin; running needs `--yes` and `{file}`; tests run in a scratch copy that is removed, the repo is untouched, and the environment is stripped (a test asserting no `SECRET_TOKEN` passes); a placed test cannot escape the scratch copy; a `bug` disposition prioritizes that category next time |
| Shared policy (D) | Every read round (ask.py) and every plan review and inspection (runner.py), for all three families, checked for network, MCP, hooks, writes, Codex outside-sandbox features and Codex shell env; the required Codex feature set is pinned in the test, and deliberately shrinking the policy was confirmed to fail it |
| Live view (E) | Table and scenario results appear in the room as result messages; a link to a run outside the Round Table home is ignored |
| CI (F) | `table.py gate` fails on serious, confident issues and never on rejected ones; `action.yml` and the example workflow parse, the action is composite, the example never uses `pull_request_target`; every shell step passes `bash -n`; actionlint 1.7.12 is clean on the example |
| Codex test runner (G) | Tests run in a locked, network-off Codex write round in the scratch copy; pass/fail comes from the CLI's event log; a guest that runs a different command gets `not_run`; extra commands are listed and ignored; the shell env excludes a planted secret |
| Performance | Sign-in probes cached 10 minutes, forgotten on setup and recheck; inspection diff capped at 200,000 characters with an instruction to read the rest |

## End-to-end smoke (fake CLIs on PATH)

`ask.py --check` found all three fake CLIs working; `table.py review --room smoke` through the real command line produced 2 issues (one merged from codex + gemini at high confidence, one critical refuted on cross-exam and shown as disputed), discarded 1 invented finding, and wrote `table.json`/`report.md` as 0600 in a 0700 run folder; `publish --to sarif` wrote a valid SARIF file.

## Windows (2026-12-16, Windows 11, Python 3.12.3)

First run of the suite on Windows: 214 of 217 passed. Two failures were a real bug: `--test-cmd` was split with POSIX `shlex`, which drops backslashes, so `C:\...\python.exe {file}` could never start. It is now split without escapes on Windows (`scenarios.split_cmd`, regression tests in `SplitCmdTests`). The third was a test-harness race: the fake CLIs append to one log in parallel, and Windows appends are not atomic; the fake now locks the log. After the fixes the full suite passes on Windows.

## Self-review fixes (2026-12-16)

Round Table reviewed its own changes since the Council fork (`cca2c0c..HEAD`, claude + codex). The host checked all nine high-severity findings against the code, and all held. Each fix has a regression test that fails on the old code:

| Finding | Fix | Test |
|---|---|---|
| Related (unchanged) files the brief points reviewers at were never secret-scanned | Scanned before any call, in the table and in scenarios | `test_a_secret_in_a_related_file_stops_the_table` |
| The secret scan stopped at column 4000 of a line | Whole lines are scanned (the patterns are linear: a 2 MB adversarial line takes about 0.5 s) | `test_secret_scan_reads_the_whole_of_a_long_line` |
| A folder in `.roundtableignore` (`secrets/`) produced no read denial | The folder is denied as a whole (`Read(<dir>/**)` for claude, the folder path for gemini); no 200-per-pattern cap | `test_an_ignored_folder_is_denied_as_a_whole` |
| Same file and category on nearby lines merged two different defects into a false 2/2 | Merging needs shared wording (8% with the same category, 12% otherwise) | `test_different_defects_on_nearby_lines_stay_separate` |
| A BLOCKED review with no findings counted as a completed review, and CI passed | BLOCKED is not a working review; parts nobody completed are recorded, shown in the report, and fail `gate` | `test_blocked_reviews_are_not_working_reviews`, `test_gate_fails_when_a_part_was_not_reviewed` |
| The GitHub review summary listed filtered-out and rejected findings | Built from the selected issues only | `test_github_summary_lists_only_the_selected_issues` |
| `scenarios.py` did not import on Python 3.10/3.11 (backslash in an f-string expression) | Rewritten; a test scans every script for 3.12-only f-string syntax | `test_no_backslash_inside_an_f_string_expression` |
| The viewer page, which holds the API token, was served to any local GET | The printed address carries a launch key, traded for an HttpOnly, SameSite=Strict cookie | `test_the_page_holding_the_token_needs_the_launch_key` |

The 24 medium and low findings from the same run were then checked the same way. All held (RT-023 is RT-008 again) and all are fixed, each with a regression test that fails on the old code (RT-017 is a speed fix with no test; RT-022's test needs symlinks, so it runs on Linux and macOS only):

| Area | Fixes |
|---|---|
| Secret gate | Files the scan cannot read (binary, over 2 MB, links) leave the scope and are listed as not reviewed; UTF-16 files are decoded and scanned; untracked links are never inlined; `latest` beside a password no longer marks it a placeholder; password and connection-string previews show only the length; a non-ASCII note signature is unsigned, not a crash |
| Codex reads | The result and the report warn when `.roundtableignore` is in use and codex is seated (its sandbox cannot deny reads) |
| Findings | A path from a reviewer is checked as text before the filesystem is touched (no SMB lookup of `//host/share`); quotes spanning a blank line anchor |
| Context | Repo-map cache written privately with a unique temp name, and a failed save never stops a review; files read only up to the cap; ignored files and credential-shaped tokens are not mapped or cached; files beyond the map cap are reported; caller search builds each file's set once |
| Memory | A new verdict on an issue replaces what the earlier verdict taught |
| Connectors | Slack's plain `ok` counts as sent; webhook errors name only the host; timeouts and missing programs become errors, not tracebacks; SARIF written 0600 |
| Runners | A note's signature is checked on the exact text delivered; a failed `.sig` move no longer drops the note; a test timeout kills the process tree and never waits forever on a grandchild; run folders inside the repository are refused before anything is created |

## Not yet verified live

These depend on real CLI behavior that fake CLIs cannot prove. Run each once on a current install before relying on it:

1. **Codex web search off.** `-c web_search="disabled"` (and `tools.web_search=false` for older CLIs) per current Codex config docs. Check: a read round asked to search the web should report it cannot.
2. **Claude `--deny-read`.** Settings `permissions.deny` with `Read(//abs/path)`. Check: ask a read round to open the denied file.
3. **Gemini `read_url(*)` deny in a read round.** Same rule as Council's plan-bound reviews (verified there on agy 1.5.21); now applied to `ask.py` read rounds too.
4. **The table end to end** on a real pull request with all three CLIs signed in.
5. **GitHub and Jira publishing** with `--yes` against a test PR and a sandbox Jira project.
6. **Codex `shell_environment_policy.inherit="core"`** keeps keys out of its shell: run a read round that prints the environment.
7. **The Action on a real pull request**, including `codex login --with-api-key` reading the key from stdin.
8. **Claude folder denial.** `Read(//abs/dir/**)` in `permissions.deny`, the same form as the allow rules. Check: put a file in an ignored folder and ask a read round to open it.

Record results here with CLI versions and dates.

### Live results, 2026-12-17, Windows 11 (claude 2.1.350, codex-cli 0.178.0, agy 1.5.32)

Each check used harmless marker files in a scratch folder outside any repository, and was judged from the run's own event log, not from what the model said.

| # | Check | Result |
|---|---|---|
| 1 | Codex web search off | **Passed.** Asked to use its web search tool, it answered "NO WEB TOOL", and the event log has no search call. |
| 2 | Claude `--deny-read` on a file | **Passed.** Read was refused ("denied by your permission settings"); Grep and Glob left the file out silently. Its marker appears nowhere in the event log. |
| 3 | Gemini `read_url(*)` deny | **Passed, but Gemini is not offline.** Page reads were refused, and the model said it had no fetch tool. But it ran `search_web` in the same read round, though told not to search. On agy 1.5.32 neither `search_web(*)` nor `search_web` in `permissions.deny` stopped it, and `toolPermission: "strict"` refused the allowed file reads too. A search query can carry text out, so Gemini rounds now report `network: true`, and `ask.py` and the table warn whenever Gemini is used. |
| 4 | Table end to end on a real PR | **Passed, two families.** A throwaway PR with four planted bugs (a percent discount used as a fraction, SQL injection, a missing tenant filter, a page off by one): codex and claude both found the discount, injection and paging bugs, all anchored; the tenant filter came back as the fix for the injection, not as its own issue. **Three families** (agy 1.5.32 added, on a scratch repository with the same file): gemini, codex and claude each found all four bugs, but each reviewer's separate injection and tenant findings were merged into one issue, which kept only the tenant title. Fixed below. |
| 5 | GitHub publishing with `--yes` | **Passed.** The review was posted with 4 inline comments, each on the line in the diff; the PR was then closed and its branch deleted. **Jira not run:** it needs `JIRA_BASE_URL`, `JIRA_EMAIL` and `JIRA_API_TOKEN` for a sandbox project. |
| 6 | Codex `inherit="core"` | **Passed.** The shell saw 51 variables against 102 in the parent, none named like a token, key, secret or password, and not a canary variable set in the parent. |
| 7 | The Action on a real PR | **Not run.** The repository has no `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` secret. |
| 8 | Claude folder denial (`/**`) | **Passed.** Same as 2 for a file inside the denied folder. |

Found and fixed during these checks (each with a test that fails on the old code):

- **Generated tests never ran under Codex on Windows.** Codex runs commands through PowerShell there. The brief's `$ ` prompt marker was copied into the command, so a full Python path failed with "The term '$' is not recognized". With plain `python`, the commands ran but were not matched back, because the PowerShell wrapper was not removed. The brief now gives the commands in a fenced block, quoted for PowerShell on Windows. The wrapper is removed in both forms Codex records: single-quoted, and double-quoted with escaped backslashes. The fake Codex now records commands the same way. After the fix, real Codex ran a passing and a failing test with both command forms, and each was recorded correctly.
- **Two different bugs on the same lines were merged into one.** Each reviewer reported SQL injection and the missing tenant filter separately. Their wording was close enough that all six findings became one issue, with one title and one fix. Clustering now merges the closest pairs first, and never puts two findings from the same reviewer into one issue. Replaying the live findings gives five issues where there were four, and the injection and the tenant bug each have all three reviewers.
- **`table.py` crashed printing its result to a Windows pipe.** The cp1252 encoding cannot hold the severity emoji. For `publish --yes`, the crash came after the post had been sent. The result is now printed as ASCII-escaped JSON.

- **A guest's whole round could fail because of the room file.** This showed up as a viewer test that failed about one run in five on Windows. Several guests of one table join the same room at once, and each replaced `room.json`. Windows refuses to replace a file another process has open ("Access is denied"), and that error failed the round, so that model's review was lost. `room.json` is now written only when it changes. The rename is retried briefly, and if it still fails the round carries on. The viewer test then passed 15 runs in a row.

## Known residuals

- **The viewer's launch key is in the address it opens.** On a shared machine another user may see a browser's command line (for example `/proc/<pid>/cmdline` on Linux). The key only opens that viewer and dies with it; use `--no-open` and paste the address yourself where that matters.
- **`tests/test_watch.py` run on its own** errors on rooms with table runs: its loader restores `sys.path`, so `watch.py`'s lazy `import connectors` fails. It passes in the full suite, and the CLI is not affected.

- **Codex reads are not path-limited.** Its read-only sandbox limits writes, not reads, so a Codex reviewer can open files outside the repository. With the network off it has no channel to send them. Use `--seats claude,gemini` where that matters.
- **Gemini `search_web`.** No deny rule was verified for it; a search query (not a page fetch) remains possible in a read round. Its research helper (`invoke_subagent`) also ran in Council's tests despite the pointer.
- **Gemini hooks.** Antigravity has no per-run switch for plugin hooks.
- **Secret scan is pattern-based.** It catches common credential shapes and assignments, not every secret. `.roundtableignore` is the reliable control for files that must never be sent.
- **Signed notes vs a guest with a shell.** A guest given `--allow shell` or `--own` runs commands as the user and could read the signing key. Those setups already require the user's explicit OK.
- **Memory poisoning.** An issue's title (model-written) can enter memory once a person disposes of it. It is capped, secret-scanned and presented as data, but read memory entries before trusting suppressions (`memory list`).
- **Running generated tests.** With `--runner codex` (default) tests run inside Codex's sandbox. With `--runner local` they run with your user's permissions; the environment is stripped, but the network and the filesystem outside the scratch copy are not sandboxed. Either way Codex can read outside the scratch copy.
- **Codex test runner on Windows (unverified).** The commands handed to Codex are quoted for a POSIX shell (`shlex.join`). Codex on Windows runs them in PowerShell, where a single-quoted path (`'C:\Py\python.exe' file`) does not run, so those results would come back `not_run`. A test command without backslash paths (`python -m pytest -q {file}`) needs no quoting; otherwise use `--runner local`.
- **CI keys in the review step.** Both API keys are in the review step's environment, so the guest CLIs inherit them (they need their own). Codex's shell does not (core env only); Claude reviewers have no shell.
- **Prompt injection.** Reviewers are told to treat repository text as data, and have no network, connectors or write access in a review, but a reviewer can still be misled into a wrong verdict. Anchoring, agreement and cross-examination reduce, not remove, that risk; the host adjudicates.
