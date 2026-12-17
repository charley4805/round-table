"""Where a table's issues go: files (Markdown, SARIF, JSON) and connected systems (GitHub, Jira,
any webhook, any local command). Standard library only, Python 3.10+.

Rules for every connector:
- A dry run is the default. Nothing leaves the machine without --yes.
- Credentials come from environment variables only; config.json stores variable *names*, never values.
- Remote endpoints must be https.
- Re-publishing is idempotent where the target allows it (Jira: a fingerprint label is checked first).

Adding a system: save it in ~/.roundtable/config.json under "connectors", for example

    "connectors": {
      "slack":  {"type": "webhook", "url_env": "SLACK_WEBHOOK_URL", "format": "slack"},
      "linear": {"type": "command", "argv": ["python", "/abs/path/to/linear_push.py"]}
    }

then `table.py publish --run <run> --to slack --yes`. A command connector receives the selected
issues as JSON on stdin and is run without a shell.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings as F  # noqa: E402
import runner as plan_runner  # noqa: E402
import secure  # noqa: E402

CONF_RANK = {"high": 0, "medium": 1, "low": 2, "disputed": 3}
ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}


class ConnectorError(Exception):
    pass


def fingerprint(issue: dict) -> str:
    key = f"{issue['path']}|{issue['category']}|{re.sub(r'[^a-z0-9]+', ' ', issue['title'].lower()).strip()}"
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def where(issue: dict) -> str:
    if issue.get("line_start"):
        end = issue.get("line_end")
        return f"{issue['path']}:{issue['line_start']}" + (f"-{end}" if end and end != issue["line_start"] else "")
    return issue["path"]


def select(table: dict, args) -> list[dict]:
    min_conf = CONF_RANK[getattr(args, "min_confidence", "medium") or "medium"]
    min_sev = F.SEVERITY_RANK[getattr(args, "min_severity", "low") or "low"]
    ids = set(getattr(args, "ids", None) or [])
    accepted = getattr(args, "accepted_only", False)
    chosen = []
    for issue in table["issues"]:
        if ids and issue["id"] not in ids:
            continue
        if not ids and CONF_RANK.get(issue["confidence"], 9) > min_conf:
            continue
        if F.SEVERITY_RANK[issue["severity"]] > min_sev:
            continue
        verdict = (table.get("dispositions", {}).get(issue["id"]) or {}).get("verdict")
        if accepted and verdict != "accept":
            continue
        if verdict == "reject":
            continue
        chosen.append(issue)
    return chosen


# ---------------------------------------------------------------- Markdown

def issue_markdown(issue: dict, heading: str = "###") -> str:
    lines = [f"{heading} {issue['id']} {ICON.get(issue['severity'], '')} {issue['severity'].upper()} · "
             f"{issue['category']} · {issue['title']}",
             f"**Where:** `{where(issue)}`  ",
             f"**Found by:** {', '.join(issue['found_by'])} ({issue['agreement']}) · **Confidence:** {issue['confidence']}"
             + (f" · severity spread {'/'.join(issue['severity_spread'])}" if len(issue['severity_spread']) > 1 else "")]
    exam = issue.get("cross_exam")
    if exam:
        lines.append(f"**Cross-exam ({exam['seat']}):** {exam['verdict']} — {exam.get('reason', '')}")
    if issue.get("anchor") not in ("anchored",):
        lines.append(f"**Anchor:** {issue.get('anchor')}")
    lines += ["", issue["evidence"]]
    if issue.get("quote"):
        lines += ["", "```", issue["quote"][:1200], "```"]
    if issue.get("fix"):
        lines += ["", f"**Fix:** {issue['fix']}"]
    return "\n".join(lines)


def markdown(table: dict) -> str:
    issues = table["issues"]
    by = {s: sum(1 for i in issues if i["severity"] == s) for s in F.SEVERITIES}
    live = [i for i in issues if i["confidence"] != "disputed"]
    disputed = [i for i in issues if i["confidence"] == "disputed"]
    out = [f"# Round Table review — {Path(table['repo']).name}", "",
           f"Scope: {table['scope']['kind']}"
           + (f" against `{(table['scope'].get('base') or '')[:12]}`" if table['scope'].get('base') else "")
           + f", {len(table['scope']['files'])} file(s), {table['parts']} part(s). "
           f"Reviewers: {', '.join(table['seats'])}. Elapsed {table['elapsed_seconds']} s.", "",
           "| Severity | Count |", "|---|---|"]
    out += [f"| {s} | {by[s]} |" for s in F.SEVERITIES]
    out += ["", f"High-confidence issues: {sum(1 for i in issues if i['confidence'] == 'high')}. "
            f"Disputed: {len(disputed)}. Discarded as unanchored or out of scope: {len(table['rejected'])}.", "",
            "> Advisory. Confidence comes from independent agreement and cross-examination, not from any "
            "model's say-so. Check each issue against the code before acting.", ""]
    if table.get("incomplete_parts"):
        out += [f"> **Not fully reviewed:** no reviewer completed part(s) {table['incomplete_parts']} "
                f"(blocked or failed). Fewer issues there does not mean fewer defects.", ""]
    for warning in table.get("warnings") or []:
        out += [f"> **Warning:** {warning}", ""]
    if table.get("unscanned"):
        out += ["> **Not reviewed (could not be secret-scanned, so not sent):** " +
                ", ".join(f"`{u['file']}` ({u['why']})" for u in table["unscanned"][:20]) +
                (" …" if len(table["unscanned"]) > 20 else ""), ""]
    out += ["## Issues", ""]
    out += [issue_markdown(i) + "\n" for i in live] or ["No issues.\n"]
    if disputed:
        out += ["## Disputed (refuted on cross-examination)", ""] + [issue_markdown(i) + "\n" for i in disputed]
    out += ["## Reviewers", "", "| Seat | Part | Model | Verdict | Findings | Seconds | Note |", "|---|---|---|---|---|---|---|"]
    for r in table["reviews"]:
        note = r.get("error") or r.get("parse_error") or ("same family as host" if r.get("same_family") else "")
        out.append(f"| {r['seat']} | {r['part']} | {r.get('model') or '?'} | {r.get('verdict') or '—'} | "
                   f"{r.get('findings', '—')} | {r.get('seconds') or '—'} | {str(note)[:120]} |")
    for r in table["reviews"]:
        if r.get("limitations"):
            out += ["", f"**{r['seat']} p{r['part']} limitations:** " + " / ".join(r["limitations"])]
    if table.get("suppressed"):
        out += ["", "## Set aside: matches something reviewed and rejected before", ""]
        out += [f"- {i['title']} (`{where(i)}`, {', '.join(i['found_by'])}) — memory {i['suppressed_by']}: "
                f"{i['suppressed_reason']}" for i in table["suppressed"]]
        out += ["", "If one of these is real, remove that memory entry: `table.py memory remove --id <id>`."]
    omitted = (table.get("context") or {}).get("omitted") or []
    related = (table.get("context") or {}).get("related") or []
    if related or omitted:
        out += ["", "## Context", "", f"Related files given to every reviewer: {len(related)}."]
        if omitted:
            out += ["Not reviewed (related, but over the context limit): " +
                    ", ".join(f"`{o['path']}`" for o in omitted[:30])]
    if table["rejected"]:
        out += ["", "<details><summary>Discarded findings</summary>", ""]
        out += [f"- `{f['seat']}` {f['anchor']}: {f['title']} ({f['path']}:{f.get('line_start')})"
                for f in table["rejected"]]
        out += ["", "</details>"]
    return "\n".join(out) + "\n"


def room_summary(table: dict) -> str:
    issues = table["issues"]
    top = [i for i in issues if i["confidence"] in ("high", "medium")][:5]
    lines = [f"The table finished: {len(issues)} issue(s) from {', '.join(table['seats'])}; "
             f"{sum(1 for i in issues if i['confidence'] == 'high')} high-confidence, "
             f"{sum(1 for i in issues if i['confidence'] == 'disputed')} disputed, "
             f"{len(table['rejected'])} discarded as unanchored."]
    lines += [f"- **{i['id']}** {i['severity']} · {i['title']} (`{where(i)}`, {i['agreement']})" for i in top]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- SARIF

def sarif(table: dict, issues: list[dict]) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules, results = {}, []
    for issue in issues:
        rule = f"round-table/{issue['category']}"
        rules.setdefault(rule, {"id": rule, "name": issue["category"].title().replace("-", ""),
                                "shortDescription": {"text": f"{issue['category']} issue found by Round Table"}})
        region = {}
        if issue.get("line_start"):
            region = {"startLine": issue["line_start"], "endLine": issue.get("line_end") or issue["line_start"]}
        results.append({
            "ruleId": rule, "level": level[issue["severity"]],
            "message": {"text": f"{issue['title']}\n\n{issue['evidence']}\n\nFix: {issue.get('fix', '')}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": issue["path"]},
                                                **({"region": region} if region else {})}}],
            "partialFingerprints": {"roundTable/v1": fingerprint(issue)},
            "properties": {"severity": issue["severity"], "confidence": issue["confidence"],
                           "found_by": issue["found_by"], "agreement": issue["agreement"]},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Round Table", "informationUri":
                                          "https://github.com/charley4805/round-table",
                                          "rules": list(rules.values())}},
                      "results": results}]}


# ---------------------------------------------------------------- GitHub

def gh(*args, stdin: str | None = None) -> str:
    exe = shutil.which("gh")
    if not exe:
        raise ConnectorError("the GitHub CLI (gh) is not installed or not on PATH; install it and run `gh auth login`")
    try:
        proc = subprocess.run([exe, *args], input=stdin.encode() if stdin else None, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise ConnectorError("gh " + " ".join(args[:3]) + " timed out after 60 s")
    except OSError as e:
        raise ConnectorError(f"could not run gh: {e}")
    if proc.returncode:
        raise ConnectorError("gh " + " ".join(args[:3]) + " failed: " +
                             proc.stderr.decode("utf-8", errors="replace").strip()[:400])
    return proc.stdout.decode("utf-8", errors="replace")


def parse_pages(text: str) -> list[dict]:
    """`gh api --paginate --jq '.[]'` prints one object per line; a plain array is accepted too."""
    text = text.strip()
    if text.startswith("["):
        try:
            value = json.loads(text)
            return [x for x in value if isinstance(x, dict)]
        except ValueError:
            pass
    out = []
    for line in text.splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            out.append(value)
    return out


def pr_ref(args) -> tuple[str, int]:
    raw = str(args.pr or "")
    m = re.match(r"https://github\.com/([^/]+/[^/]+)/pull/(\d+)", raw)
    if m:
        return m.group(1), int(m.group(2))
    if not raw.isdigit():
        raise ConnectorError("--pr takes a pull request number or URL")
    repo = args.github_repo or json.loads(gh("repo", "view", "--json", "nameWithOwner"))["nameWithOwner"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        raise ConnectorError("--github-repo must be owner/repo")
    return repo, int(raw)


def commentable_lines(patch: str) -> set:
    """Right-side line numbers a review comment may attach to (added or context lines in the patch)."""
    lines, right = set(), 0
    for row in (patch or "").splitlines():
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", row)
        if m:
            right = int(m.group(1))
            continue
        if row.startswith("-"):
            continue
        if row.startswith("+") or row.startswith(" "):
            lines.add(right)
            right += 1
    return lines


def github_payload(table: dict, issues: list[dict], head_sha: str, files: list[dict]) -> dict:
    allowed = {f["filename"]: commentable_lines(f.get("patch", "")) for f in files}
    comments, elsewhere = [], []
    for issue in issues:
        line = issue.get("line_end") or issue.get("line_start")
        body = issue_markdown(issue, "####")
        if issue["path"] in allowed and line in allowed[issue["path"]]:
            comments.append({"path": issue["path"], "line": line, "side": "RIGHT", "body": body})
        else:
            elsewhere.append(issue)            # GitHub refuses a comment on a line outside the diff
    # Only the selected issues: the summary must not leak findings filtered out or rejected.
    summary = room_summary({**table, "issues": issues})
    if elsewhere:
        summary += "\n### Outside the diff\n\n" + "\n\n".join(issue_markdown(i, "####") for i in elsewhere)
    return {"commit_id": head_sha, "event": "COMMENT", "body": summary[:60_000], "comments": comments}


def publish_github(table: dict, issues: list[dict], args) -> dict:
    repo, number = pr_ref(args)
    head = json.loads(gh("api", f"repos/{repo}/pulls/{number}"))["head"]["sha"]
    files = parse_pages(gh("api", "--paginate", f"repos/{repo}/pulls/{number}/files",
                           "--jq", ".[] | {filename, patch}"))
    payload = github_payload(table, issues, head, files)
    if not args.yes:
        return {"ok": True, "dry_run": True, "target": f"{repo}#{number}", "payload": payload}
    reply = json.loads(gh("api", "-X", "POST", f"repos/{repo}/pulls/{number}/reviews", "--input", "-",
                          stdin=json.dumps(payload)))
    return {"ok": True, "posted": reply.get("html_url"), "inline": len(payload["comments"])}


# ---------------------------------------------------------------- Jira

def env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConnectorError(f"set {name} in the environment (credentials are never stored in config)")
    return value


def https(url: str) -> str:
    # The URL itself is never echoed: for a webhook the path (or a prefix of it) is the credential.
    scheme = urllib.parse.urlparse(url).scheme
    if scheme != "https":
        raise ConnectorError(f"refusing a non-https endpoint (scheme {scheme or 'missing'!r})")
    return url.rstrip("/")


def http(method: str, url: str, body=None, headers=None, timeout=30, *, secret_path=False, expect_json=True):
    """One HTTPS request. secret_path: the URL path is a credential (webhooks), so errors name only
    the host. expect_json=False: any 2xx body counts as success (Slack answers with plain 'ok')."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(https(url), data=data, method=method,
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          **(headers or {})})
    parts = urllib.parse.urlparse(url)
    where = parts.netloc if secret_path else parts.netloc + parts.path
    try:
        with urllib.request.urlopen(req, timeout=timeout) as reply:
            raw = reply.read()
    except urllib.error.HTTPError as e:
        detail = "" if secret_path else ": " + e.read().decode("utf-8", errors="replace")[:300]
        raise ConnectorError(f"{method} {where} -> HTTP {e.code}{detail}")
    except urllib.error.URLError as e:
        raise ConnectorError(f"{method} {parts.netloc} failed: {e.reason}")
    except OSError as e:                     # a socket timeout while reading the reply
        raise ConnectorError(f"{method} {parts.netloc} failed: {e}")
    if not expect_json or not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        raise ConnectorError(f"{method} {where} answered with something that is not JSON")


def adf(text: str) -> dict:
    """Plain paragraphs and code blocks in Atlassian Document Format."""
    content, code = [], None
    for block in re.split(r"(```.*?```)", text, flags=re.S):
        if block.startswith("```"):
            code = block.strip("`").split("\n", 1)[-1]
            content.append({"type": "codeBlock", "content": [{"type": "text", "text": code[:4000]}]})
        else:
            for para in [p.strip() for p in block.split("\n\n") if p.strip()]:
                content.append({"type": "paragraph", "content": [{"type": "text", "text": para[:4000]}]})
    return {"type": "doc", "version": 1, "content": content}


def jira_issue(issue: dict, project: str, kind: str, table: dict) -> dict:
    priority = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}[issue["severity"]]
    text = (f"Found by Round Table ({', '.join(issue['found_by'])}, agreement {issue['agreement']}, "
            f"confidence {issue['confidence']}) in {Path(table['repo']).name}.\n\n"
            f"Where: {where(issue)}\n\n{issue['evidence']}\n\n"
            + (f"```\n{issue['quote']}\n```\n\n" if issue.get("quote") else "")
            + f"Fix: {issue.get('fix', '')}")
    return {"fields": {"project": {"key": project}, "issuetype": {"name": kind},
                       "summary": f"[{issue['severity'].upper()}] {issue['title']}"[:250],
                       "description": adf(text), "priority": {"name": priority},
                       "labels": ["round-table", f"rt-{fingerprint(issue)}", issue["category"]]}}


def publish_jira(table: dict, issues: list[dict], args) -> dict:
    project = args.jira_project or ""
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,19}", project):
        raise ConnectorError("--jira-project takes a project key such as XSPAN")
    payloads = [jira_issue(i, project, args.jira_type, table) for i in issues]
    if not args.yes:
        return {"ok": True, "dry_run": True, "count": len(payloads), "payloads": payloads,
                "note": "If the host has an Atlassian connector, it may create these through it instead."}
    import base64
    base = https(env("JIRA_BASE_URL"))
    auth = base64.b64encode(f"{env('JIRA_EMAIL')}:{env('JIRA_API_TOKEN')}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}"}
    created, skipped = [], []
    for issue, payload in zip(issues, payloads):
        label = f"rt-{fingerprint(issue)}"
        found = http("POST", f"{base}/rest/api/3/search/jql",
                     {"jql": f'project = "{project}" AND labels = "{label}"', "maxResults": 1, "fields": ["key"]},
                     headers)
        if found.get("issues"):
            skipped.append(found["issues"][0].get("key"))
            continue
        reply = http("POST", f"{base}/rest/api/3/issue", payload, headers)
        created.append(reply.get("key"))
    return {"ok": True, "created": created, "already_filed": skipped}


# ---------------------------------------------------------------- webhook / command

def slack_text(table: dict, issues: list[dict]) -> dict:
    lines = [f"*Round Table* — {Path(table['repo']).name}: {len(issues)} issue(s)"]
    lines += [f"• *{i['id']}* {i['severity']} · {i['title']} (`{where(i)}`, {i['agreement']})" for i in issues[:20]]
    return {"text": "\n".join(lines)}


def publish_webhook(conf: dict, table: dict, issues: list[dict], args) -> dict:
    url_env = conf.get("url_env")
    if not url_env:
        raise ConnectorError("a webhook connector needs url_env: the name of the variable holding the URL")
    body = slack_text(table, issues) if conf.get("format") == "slack" else \
        {"tool": "round-table", "repo": Path(table["repo"]).name, "issues": issues}
    if not args.yes:
        return {"ok": True, "dry_run": True, "url_from": url_env, "body": body}
    http("POST", env(url_env), body, secret_path=True, expect_json=False)
    return {"ok": True, "sent": len(issues)}


def publish_command(conf: dict, table: dict, issues: list[dict], args) -> dict:
    argv = conf.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
        raise ConnectorError("a command connector needs argv: a list of strings, run without a shell")
    payload = json.dumps({"tool": "round-table", "repo": table["repo"], "issues": issues}, ensure_ascii=False)
    if not args.yes:
        return {"ok": True, "dry_run": True, "argv": argv, "issues": len(issues)}
    timeout = conf.get("timeout", 120)
    try:
        proc = subprocess.run(argv, input=payload.encode(), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ConnectorError(f"{argv[0]} did not finish within {timeout} s")
    except OSError as e:
        raise ConnectorError(f"could not run {argv[0]}: {e}")
    if proc.returncode:
        raise ConnectorError(f"{argv[0]} exited {proc.returncode}: "
                             f"{proc.stderr.decode('utf-8', errors='replace')[:300]}")
    return {"ok": True, "sent": len(issues), "output": proc.stdout.decode("utf-8", errors="replace")[:2000]}


# ---------------------------------------------------------------- dispatch

def publish(to: str, table: dict, folder: Path, args) -> dict:
    issues = select(table, args)
    try:
        if to == "markdown":
            path = Path(args.out) if args.out else folder / "report.md"
            secure.private_write(path, markdown({**table, "issues": issues}))
            return {"ok": True, "file": str(path), "issues": len(issues)}
        if to == "sarif":
            path = Path(args.out) if args.out else folder / "report.sarif"
            secure.private_write(path, json.dumps(sarif(table, issues), indent=1))
            return {"ok": True, "file": str(path), "issues": len(issues)}
        if to == "json":
            path = Path(args.out) if args.out else folder / "issues.json"
            secure.private_write(path, secure.dumps(issues))
            return {"ok": True, "file": str(path), "issues": len(issues)}
        if to == "github":
            return publish_github(table, issues, args)
        if to == "jira":
            return publish_jira(table, issues, args)
        conf = (plan_runner.load_config().get("connectors") or {}).get(args.name or to)
        if not isinstance(conf, dict):
            raise ConnectorError(f"unknown target '{to}': use markdown, sarif, json, github, jira, or a connector "
                                 "saved under \"connectors\" in config.json")
        if conf.get("type") == "webhook":
            return publish_webhook(conf, table, issues, args)
        if conf.get("type") == "command":
            return publish_command(conf, table, issues, args)
        raise ConnectorError(f"connector '{to}' has unknown type {conf.get('type')!r}")
    except ConnectorError as e:
        return {"ok": False, "error": str(e)}
