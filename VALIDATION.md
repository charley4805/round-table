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
| Performance | Sign-in probes cached 10 minutes, forgotten on setup and recheck; inspection diff capped at 200,000 characters with an instruction to read the rest |

## End-to-end smoke (fake CLIs on PATH)

`ask.py --check` found all three fake CLIs working; `table.py review --room smoke` through the real command line produced 2 issues (one merged from codex + gemini at high confidence, one critical refuted on cross-exam and shown as disputed), discarded 1 invented finding, and wrote `table.json`/`report.md` as 0600 in a 0700 run folder; `publish --to sarif` wrote a valid SARIF file.

## Not yet verified live

These depend on real CLI behavior that fake CLIs cannot prove. Run each once on a current install before relying on it:

1. **Codex web search off.** `-c web_search="disabled"` (and `tools.web_search=false` for older CLIs) per current Codex config docs. Check: a read round asked to search the web should report it cannot.
2. **Claude `--deny-read`.** Settings `permissions.deny` with `Read(//abs/path)`. Check: ask a read round to open the denied file.
3. **Gemini `read_url(*)` deny in a read round.** Same rule as Council's plan-bound reviews (verified there on agy 1.5.21); now applied to `ask.py` read rounds too.
4. **The table end to end** on a real pull request with all three CLIs signed in.
5. **GitHub and Jira publishing** with `--yes` against a test PR and a sandbox Jira project.

Record results here with CLI versions and dates.

## Known residuals

- **Codex reads are not path-limited.** Its read-only sandbox limits writes, not reads, so a Codex reviewer can open files outside the repository. With the network off it has no channel to send them. Use `--seats claude,gemini` where that matters.
- **Gemini `search_web`.** No deny rule was verified for it; a search query (not a page fetch) remains possible in a read round. Its research helper (`invoke_subagent`) also ran in Council's tests despite the pointer.
- **Gemini hooks.** Antigravity has no per-run switch for plugin hooks.
- **Secret scan is pattern-based.** It catches common credential shapes and assignments, not every secret. `.roundtableignore` is the reliable control for files that must never be sent.
- **Signed notes vs a guest with a shell.** A guest given `--allow shell` or `--own` runs commands as the user and could read the signing key. Those setups already require the user's explicit OK.
- **Prompt injection.** Reviewers are told to treat repository text as data, and have no network, connectors or write access in a review, but a reviewer can still be misled into a wrong verdict. Anchoring, agreement and cross-examination reduce, not remove, that risk; the host adjudicates.
