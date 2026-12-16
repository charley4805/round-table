# The Table

Several model families review the same change at once, blind to each other. The script checks every finding against the real code, merges the ones that describe the same defect, sends anything only one family found to a different family to confirm or refute, and writes one report. It is the level for finding issues: a pull request, a branch, a risky diff, a plan before it is built. Read [../SKILL.md](../SKILL.md) first; its rules apply here.

The table never approves anything and never writes to the repository. You adjudicate.

## Run it

```
python SCRIPTS/table.py review --host <host> --repo <repo root> [--base <ref>] [--context <file>]
python SCRIPTS/table.py review --host <host> --repo <repo root> --paths src/auth src/api/users.py
python SCRIPTS/table.py review --host <host> --repo <repo root> --plan PLAN.md
```

- **Scope.** Default: everything that changed against the merge base with the remote's default branch, untracked files included. `--base` picks the ref, `--paths` reviews files or folders instead, `--plan` reviews a plan file.
- **Context.** Write two to five lines in a file for `--context`: what the change is for, who it serves, what is already settled. Do not put your own opinion of the code in it; the reviewers stay blind.
- **Seats.** Every working family by default, including a fresh copy of your own (it saw none of this conversation; the report flags it). `--seats codex,gemini` narrows it; `--exclude-host` drops your own family.
- **Lens.** `--lens all` (default) has each reviewer cover everything, which makes agreement meaningful. `--lens rotate` spreads security, correctness and performance across reviewers when the change is large and you want depth.
- **Large changes** are split into parts that fit `--budget` characters of diff (default 60,000) and `--files-per-chunk` files (default 25). Each part goes to every seat.
- **Watching.** `--room <id>` puts every reviewer in a Round Table Live room.

Run it in the background. It prints one line of JSON at the end with `run`, `report`, `table`, counts and `failed_reviewers`.

## What the script guarantees

| Step | What happens | Why |
|---|---|---|
| Egress gate | `.roundtableignore` and built-in ignores (dependencies, binaries) are dropped from scope; every remaining file is secret-scanned. A hit stops the table before any model is called. | Nothing you would not paste into a public issue is sent to three vendors. |
| Blind fan-out | Each seat gets the same brief, read-only, with no network, connectors, MCP servers or hooks. | Independent opinions; no exfiltration channel. |
| Anchoring | Every finding must cite path, lines and an exact quote. The quote is searched in the file: `anchored`, `moved` (lines corrected), `unverified` (no quote, lines exist), or discarded as `unanchored`, `bad_lines`, `missing_file`, `outside_repo`. | Invented findings never reach you with the same weight as real ones. A path outside the repository is never opened. |
| Clustering | Same file, overlapping lines, same category or overlapping wording → one issue with `found_by`. | Three models saying the same thing is one issue with strong evidence, not three issues. |
| Cross-exam | An issue only one family found goes to a different family, which confirms, refutes or is unsure, with a line number. | Single-source findings are where false positives live. |
| Confidence | `high`: two or more families, or confirmed on cross-exam. `medium`: one family, anchored, not contested. `low`: weak anchor or unsure cross-exam. `disputed`: refuted. | Confidence comes from independent agreement, never from a model's own say-so. |

## Then you adjudicate

1. Read `report.md`. Start with critical and high, then high confidence.
2. **Check each issue you will act on against the code yourself.** The script proved the quote exists; it did not prove the bug. A disputed issue is not dismissed: read both sides.
3. Record each call so the table learns which families are precise on which kinds of issue:
   ```
   python SCRIPTS/table.py dispose --run <run> --id RT-003 --verdict accept|reject [--note "why"]
   python SCRIPTS/table.py stats
   ```
4. Report to the user: how many issues, what you checked and what held, the ones that matter most, and the path to the report. If the room is watched, post `room_summary` with `ask.py --say` after adding your own verdict.

## Sending issues somewhere

Every target is a dry run until `--yes`. Ask the user before anything leaves the machine, and show them what will be sent.

```
python SCRIPTS/table.py publish --run <run> --to markdown|sarif|json [--out <file>]
python SCRIPTS/table.py publish --run <run> --to github --pr <number or URL> [--yes]
python SCRIPTS/table.py publish --run <run> --to jira --jira-project XSPAN [--jira-type Bug] [--yes]
python SCRIPTS/table.py publish --run <run> --to <saved connector name> [--yes]
```

- Filters: `--min-confidence` (default `medium`), `--min-severity`, `--ids RT-001 RT-004`, `--accepted-only`. Rejected issues are never published.
- **GitHub** uses the `gh` CLI's sign-in. Issues on lines inside the diff become inline comments; the rest go in the review body. The review is a `COMMENT`, never an approval or a request for changes.
- **Jira** reads `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN` from the environment. Each ticket carries a fingerprint label, so publishing twice does not file twice. If you have an Atlassian connector, you may instead create the tickets through it from `publish --to json`.
- **Anything else** (Slack, Linear, Teams, a ticketing script): save a connector under `"connectors"` in `~/.roundtable/config.json`. A `webhook` takes `url_env` (the *name* of the variable holding the URL) and `format` (`slack` or `json`); a `command` takes `argv` (run without a shell, issues as JSON on stdin). Credentials are never stored in the config.

## Costs and limits

- Calls: seats × parts for the review, plus at most one cross-exam call per verifying seat. Subscription CLIs bill against the user's plan, not per token.
- `--timeout` (default 900 s) applies per reviewer. One reviewer failing does not end the table; all failing does.
- More than 400 files in scope is refused: narrow it.
- Codex can read outside the repository in read-only mode (its sandbox limits writes, not reads). With the network off it has no way to send what it read, but do not run the table on a machine where that matters without `--seats claude,gemini`, whose file tools are held to the folders given.
