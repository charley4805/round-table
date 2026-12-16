# Round Table

**Several model families review the same change, blind and in parallel. Every finding is checked against the real code, merged across models, cross-examined by a family that did not raise it, and published where your team works.**

Round Table is a skill for Claude Code, Codex and Antigravity. It runs through the command-line tools you already have and are signed in to (`claude`, `codex`, `agy`). There are no API keys and no per-token billing beyond your existing plans. It is derived from [Council](https://github.com/chaseai-yt/council) by Chase AI (MIT) and keeps all of Council's levels, with a hardened core and a new multi-model review pipeline.

## Why

A model reviewing alone agrees with itself, and its false positives arrive with the same confidence as its real findings. Round Table follows four rules:

- **Independent eyes.** Reviewers come from different model families and never see each other's answers.
- **Proof over prose.** Every finding has to quote the code it accuses. A quote that is not in the file is discarded before anyone reads it.
- **Agreement is evidence; a vote is not.** Two families finding the same defect independently makes it high confidence. A defect only one family found goes to another family to confirm or refute.
- **The table advises. You decide.** Nothing is approved automatically, and nothing leaves the machine without `--yes`.

## The levels

| Level | You say | What happens |
|---|---|---|
| **Table** | "round table this PR", "have every model review this" | Every working family reviews blind in parallel, then anchor → cluster → cross-exam → report. [levels/table.md](skills/round-table/levels/table.md) |
| **Ask** | "get a second opinion from Codex" | One guest, one blind round, compared and fact-checked by the host. |
| **Back and forth** | "push back on its second point" | More rounds in one conversation, to a cap. |
| **Hand-off** | "have Codex build this while you do the docs" | The guest builds in a folder of its own; the host checks before anything lands. |
| **Loop** | "/round-table loop" | Recon, questions, a locked plan, review bound to the plan's hash, a build, and inspection by a family that did not build it. |

```text
round table this branch against main
round table src/auth and src/api/users.py, security lens
have every model review PLAN.md before we build it
publish the high-confidence issues to PR 482 as review comments
file the accepted issues in Jira project XSPAN
```

## The Table pipeline

```text
scope ──► egress gate ──► blind fan-out ──► anchor ──► cluster ──► cross-exam ──► report ──► publish
diff /     .roundtable-     codex, gemini,    quote in   same defect   solo issues →   md, json   GitHub, Jira,
paths /    ignore + secret  claude (fresh)    the file?  → found_by    another family  SARIF      webhook, command
plan       scan; stop on hit read-only, no net
```

Confidence: **high** = found by two or more families, or confirmed on cross-exam. **medium** = one family, anchored, uncontested. **low** = weak anchor or unsure cross-exam. **disputed** = refuted (shown, never hidden).

Three agents support the table:

- **Context controller** picks what every reviewer reads beyond the diff: callers of the changed symbols and code on the same risky surface (auth, tenancy, data writes), ordered by risk and within budget, from a repo map cached by file content. Everything left out is listed as *not reviewed*.
- **Memory agent** learns from your `dispose` decisions only: rejected patterns are set aside next time, families are told about their blind spots, and conventions and lessons go into every brief as notes. Each entry is checked against precision and suspended if it makes results worse. The models are not retrained; their briefs improve.
- **Test-case agent** (`table.py scenarios`) has every family invent unusual test scenarios blind, merges duplicates, drops what the suite already covers, and writes the rest as Scenario → Preconditions → Steps/Input → Expected Result, Gherkin and test skeletons. With `--run-tests --yes` it runs them in a stripped scratch copy; failures become leads.

`table.py stats` shows per-model, per-category precision, so you can see which families are reliable for which kinds of issue.

## Security model

| Control | Round Table | Council (upstream) |
|---|---|---|
| Reviewer network access | **Off** for every read round and review. `--research` turns it on. | Web search/fetch on in read rounds |
| Secret egress | Briefs and every file in scope are secret-scanned; a hit stops the call. `.roundtableignore` excludes files. | None |
| Notes from the live viewer | HMAC-signed; unsigned inbox files are delivered as **untrusted**, never as user instructions | Any file in the inbox was a user message |
| Viewer reads (`GET /api/*`) | Token required | Open to any local process |
| Records on disk | `~/.roundtable` and every run folder `0700`, files `0600`; retention purge (30 days default) | Run folders `0755`, kept forever |
| Guest launch flags | One shared policy for both runners (`providers.py`) with a contract test over every read path; all six Codex outside-sandbox features off; guest shells get core env only | Two runners drifted; plan-bound Codex runs left `multi_agent`, `computer_use`, `browser_use` on |
| Reviewer file paths | Resolved inside the repo only (symlinks included); never read outside | n/a |
| Publishing | Dry run by default; credentials from env only; https only; idempotent Jira | n/a |

Kept from Council: capability limits set by CLI flags rather than asking the model; connectors, MCP servers and hooks off for guests; approvals bound to the plan's SHA-256 and a diff snapshot; the builder never inspects its own build; guests cannot call guests.

Known residuals are listed in [VALIDATION.md](VALIDATION.md#known-residuals).

## Install

Python 3.10+ and at least one signed-in CLI: Claude Code (`claude`), Codex (`codex`) or Antigravity (`agy`). With two or more you get independent families. With one, the second reviewer is a fresh copy of the same model, and every report says so.

**Claude Code plugin**

```text
/plugin marketplace add charley4805/round-table
/plugin install round-table@round-table
```

**Manual (Claude Code, Codex, Antigravity)**

```bash
git clone https://github.com/charley4805/round-table
mkdir -p ~/.claude/skills ~/.agents/skills
cp -R round-table/skills/round-table ~/.claude/skills/
cp -R round-table/skills/round-table ~/.agents/skills/
```

**First use.** Ask for a review. Round Table checks which CLIs are installed and signed in, sends each a one-word connection test (no project material), and saves what works in `~/.roundtable/config.json`.

```text
python skills/round-table/scripts/ask.py --check --host claude
python skills/round-table/scripts/table.py review --host claude --repo . --base main
```

## CI

`action.yml` makes the repo a GitHub Action. Copy `examples/round-table-pr.yml` into the reviewed repo's `.github/workflows/`, add `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` as Actions secrets, and every pull request gets a Round Table review comment, a job-summary report, SARIF, and (with `fail-on`) a failing check on serious, confident issues. CI is the only place Round Table needs API keys; on your machine it uses your signed-in CLIs.

## Connectors

| Target | How | Credentials |
|---|---|---|
| Markdown, JSON, SARIF | `publish --to markdown`, `json` or `sarif` | none |
| GitHub PR review | `publish --to github --pr 482 --yes` (inline on diff lines, the rest in the body; always `COMMENT`) | `gh auth login` |
| Jira | `publish --to jira --jira-project XSPAN --yes` (fingerprint label prevents duplicates) | `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN` |
| Slack or any webhook | config `{"type": "webhook", "url_env": "SLACK_WEBHOOK_URL", "format": "slack"}` | URL from the named env var |
| Anything else (Linear, Teams, your tracker) | config `{"type": "command", "argv": ["python", "/abs/push.py"]}`; issues arrive as JSON on stdin | your script's own |

The host agent can also use its own connectors (for example an Atlassian or GitHub MCP server) with `publish --to json`.

## Repository layout

| Path | What it is |
|---|---|
| `skills/round-table/SKILL.md` | The skill: levels, who gets called, rules |
| `skills/round-table/levels/` | Table, back and forth, hand-off, loop |
| `skills/round-table/seats/` | Per-family capability cards and what was verified |
| `skills/round-table/scripts/table.py` | The table pipeline, dispositions, stats, publish |
| `skills/round-table/scripts/findings.py` | Parse, anchor, cluster, score |
| `skills/round-table/scripts/connectors.py` | Markdown, SARIF, JSON, GitHub, Jira, webhook, command |
| `skills/round-table/scripts/context.py`, `memory.py`, `scenarios.py` | Context controller, memory agent, test-case agent |
| `skills/round-table/scripts/secure.py` | Private storage, retention, signed notes, secret scan, ignore rules |
| `skills/round-table/scripts/ask.py`, `runner.py` | Free-form and plan-bound runners (from Council, hardened) |
| `skills/round-table/scripts/watch.py`, `challenge.py`, `watch/` | Round Table Live viewer |

## Development

```text
python -m pip install -r requirements-dev.txt
python scripts/validate.py
python -m unittest discover -s tests -v
```

The tests drive every runner against fake CLIs and disposable git repositories; no model quota is used. CI runs on Linux, macOS and Windows.

## Credits

Round Table is derived from [Council](https://github.com/chaseai-yt/council) © Chase AI, MIT. The glossary and decision-record formats are adapted from [Matt Pocock's skills](https://github.com/mattpocock/skills), MIT. See [LICENSE](LICENSE).
