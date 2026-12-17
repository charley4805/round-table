"""Findings: parse what reviewers return, check it against the real files, merge across models.

Standard library only, Python 3.10+. Nothing here calls a model.

Every reviewer answer is untrusted text. A path in a finding is only ever resolved inside the
repository; anything that points outside it is rejected, never read.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CATEGORIES = ("security", "privacy", "correctness", "data-integrity", "reliability", "performance",
              "scalability", "cost", "maintainability", "test-gap", "spec", "other")
CONFIDENCE = ("high", "medium", "low")
SEVERITY_ALIASES = {"blocker": "critical", "crit": "critical", "major": "high", "important": "high",
                    "moderate": "medium", "minor": "low", "nit": "low", "info": "low", "trivial": "low"}
MAX_FILE_BYTES = 3_000_000
LINE_TOLERANCE = 3              # lines two findings may be apart and still be the same issue
WINDOW = 6                      # lines around the cited range searched first for the quote

REVIEW_SCHEMA = {
    "verdict": "APPROVED | REVISE | BLOCKED",
    "summary": "two or three sentences",
    "findings": [{
        "id": "short unique id, e.g. F1",
        "title": "one line naming the defect",
        "severity": "critical | high | medium | low",
        "category": " | ".join(CATEGORIES),
        "path": "file path relative to the repository root",
        "line_start": 1, "line_end": 1,
        "quote": "the exact code at those lines, copied from the file (1-6 lines)",
        "evidence": "the concrete failure: inputs or state -> wrong result, crash or exposure",
        "fix": "the smallest change that removes it",
        "confidence": "high | medium | low",
    }],
    "coverage": ["what you actually read"],
    "limitations": ["what you could not check"],
}


# ---------------------------------------------------------------- parsing

def extract_json(text: str):
    """The review object from an answer: the last fenced ```json block, else the outermost {...}."""
    if not isinstance(text, str):
        return None
    blocks = re.findall(r"```(?:json)?\s*\n(.*?)```", text, flags=re.S)
    for block in reversed(blocks):
        try:
            value = json.loads(block)
            if isinstance(value, dict):
                return value
        except ValueError:
            continue
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        try:
            value = json.loads(text[start:end + 1])
            return value if isinstance(value, dict) else None
        except ValueError:
            return None
    return None


def _int(value):
    try:
        number = int(str(value).strip().split("-")[0])
        return number if number > 0 else None
    except (ValueError, TypeError):
        return None


def _str(value, limit=4000):
    return str(value).strip()[:limit] if value is not None else ""


def normalize_finding(raw: dict, seat: str, index: int) -> tuple[dict | None, str | None]:
    """A clean finding, or (None, reason) when it cannot be used at all."""
    if not isinstance(raw, dict):
        return None, "not an object"
    path = _str(raw.get("path") or raw.get("file"), 500).replace("\\", "/")
    m = re.match(r"^(.*?):(\d+)(?:-(\d+))?$", path)       # "a/b.py:12-14" in the path field
    start, end = _int(raw.get("line_start") or raw.get("line")), _int(raw.get("line_end"))
    if m and not start:
        path, start, end = m.group(1), int(m.group(2)), int(m.group(3) or m.group(2))
    evidence = _str(raw.get("evidence") or raw.get("description") or raw.get("problem"))
    title = _str(raw.get("title") or raw.get("summary"), 200) or evidence.split(". ")[0][:120]
    if not path or not (evidence or title):
        return None, "missing path or evidence"
    severity = _str(raw.get("severity"), 20).lower()
    severity = SEVERITY_ALIASES.get(severity, severity)
    if severity not in SEVERITIES:
        severity = "medium"
    category = _str(raw.get("category"), 40).lower().replace(" ", "-")
    if category not in CATEGORIES:
        category = "other"
    confidence = _str(raw.get("confidence"), 20).lower()
    if confidence not in CONFIDENCE:
        confidence = "medium"
    end = end or start
    if start and end and end < start:
        start, end = end, start
    return {
        "id": f"{seat}:{_str(raw.get('id'), 40) or index}",
        "seat": seat, "title": title, "severity": severity, "category": category,
        "path": path, "line_start": start, "line_end": end,
        "quote": _str(raw.get("quote") or raw.get("code"), 2000),
        "evidence": evidence, "fix": _str(raw.get("fix") or raw.get("recommendation")),
        "reviewer_confidence": confidence,
    }, None


def parse_review(answer: str, seat: str) -> dict:
    """{verdict, summary, findings, coverage, limitations, malformed, parse_error}."""
    value = extract_json(answer)
    out = {"seat": seat, "verdict": None, "summary": "", "findings": [], "coverage": [], "limitations": [],
           "malformed": [], "parse_error": None}
    if value is None:
        out["parse_error"] = "no JSON review object in the answer"
        return out
    verdict = _str(value.get("verdict"), 20).upper()
    out["verdict"] = verdict if verdict in ("APPROVED", "REVISE", "BLOCKED") else None
    out["summary"] = _str(value.get("summary"), 2000)
    for key in ("coverage", "limitations"):
        items = value.get(key)
        out[key] = [_str(x, 500) for x in items if _str(x)] if isinstance(items, list) else []
    raw_findings = value.get("findings")
    if not isinstance(raw_findings, list):
        raw_findings = []
    seen = set()
    for i, raw in enumerate(raw_findings, 1):
        finding, why = normalize_finding(raw, seat, i)
        if finding is None:
            out["malformed"].append({"index": i, "reason": why})
            continue
        while finding["id"] in seen:
            finding["id"] += "'"
        seen.add(finding["id"])
        out["findings"].append(finding)
    return out


# ---------------------------------------------------------------- anchoring

def safe_path(repo: Path, rel: str) -> Path | None:
    """The file a finding names, only if it resolves inside the repository."""
    # The path is model output, so it is checked as text before anything touches the filesystem:
    # resolving "//host/share/x" on Windows opens an SMB connection (and can leak credentials).
    raw = rel.strip().strip("`'\"").replace("\\", "/")
    if not raw or "\0" in raw or raw.startswith("//"):
        return None
    given = Path(repo).absolute()
    repo = Path(repo).resolve()
    pure = PureWindowsPath(raw) if os.name == "nt" else PurePosixPath(raw)
    if pure.drive or pure.root:
        if not pure.is_absolute():          # "C:foo" or "/etc" on Windows: relative to somewhere else
            return None
        norm = Path(os.path.normpath(raw))
        for base in (repo, given):
            try:
                candidate = norm.relative_to(base)
                break
            except ValueError:
                continue
        else:
            return None
    else:
        candidate = Path(raw)
    rel = str(candidate).replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    if not rel or rel == "." or "\0" in rel:
        return None
    try:
        full = (repo / rel).resolve()
        full.relative_to(repo)
    except (ValueError, OSError):
        return None
    return full


def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


class SourceFile:
    """A file's lines, squashed for whitespace-insensitive search, with offset -> line mapping."""

    def __init__(self, path: Path):
        data = path.read_bytes()[:MAX_FILE_BYTES]
        self.lines = data.decode("utf-8", errors="replace").splitlines()
        self.flat, self.starts = "", []
        parts, pos = [], 0
        for line in self.lines:
            squashed = _squash(line)
            self.starts.append(pos)          # a blank line starts where the next text does
            if squashed:                     # (so a quote spanning a blank line still matches)
                parts.append(squashed)
                pos += len(squashed) + 1
        self.flat = " ".join(parts)

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def find(self, quote: str, near: int | None):
        """(start_line, end_line) of the occurrence nearest `near`, or None."""
        q = _squash(quote)
        # Reviewers often prefix quoted lines with numbers ("12: code" / "12 | code").
        q2 = _squash(re.sub(r"(?m)^\s*\d+\s*[:|]\s?", "", quote))
        best = None
        for needle in dict.fromkeys(n for n in (q, q2) if len(n) >= 4):
            at = self.flat.find(needle)
            while at != -1:
                start = self.line_of(at)
                end = self.line_of(at + len(needle) - 1)
                score = abs(start - near) if near else 0
                if best is None or score < best[0]:
                    best = (score, start, end)
                at = self.flat.find(needle, at + 1)
        return (best[1], best[2]) if best else None


def anchor(finding: dict, repo: Path, cache: dict | None = None) -> dict:
    """Check a finding against the file it cites. Sets `anchor` and may correct the lines.

    anchored     the quote is at (or within a few lines of) the cited lines
    moved        the quote is in the file, elsewhere; lines corrected
    unverified   no quote given, but the cited lines exist
    unanchored   the quote is not in the file: likely invented
    bad_lines    no quote, and the cited lines do not exist
    missing_file the file does not exist in the repository
    outside_repo the path points outside the repository (never read)
    """
    cache = {} if cache is None else cache
    full = safe_path(repo, finding["path"])
    if full is None:
        finding["anchor"] = "outside_repo"
        return finding
    if not full.is_file():
        finding["anchor"] = "missing_file"
        return finding
    finding["path"] = full.relative_to(Path(repo).resolve()).as_posix()
    key = str(full)
    if key not in cache:
        try:
            cache[key] = SourceFile(full)
        except OSError:
            finding["anchor"] = "missing_file"
            return finding
    source = cache[key]
    start, end = finding.get("line_start"), finding.get("line_end")
    total = len(source.lines)
    if finding.get("quote"):
        hit = source.find(finding["quote"], start)
        if hit is None:
            finding["anchor"] = "unanchored"
            return finding
        near = start is not None and abs(hit[0] - start) <= WINDOW
        finding["anchor"] = "anchored" if near else "moved"
        if not near:
            finding["cited_lines"] = [start, end]
        finding["line_start"], finding["line_end"] = hit
        return finding
    if start and start <= total and (end or start) <= total:
        finding["anchor"] = "unverified"
    else:
        finding["anchor"] = "bad_lines"
    return finding


USABLE_ANCHORS = ("anchored", "moved", "unverified")


def excerpt(repo: Path, finding: dict, cache: dict, around: int = 8) -> str:
    """Numbered lines around a finding, read from the repository (for cross-examination)."""
    full = safe_path(repo, finding["path"])
    if full is None or not full.is_file():
        return ""
    source = cache.get(str(full))
    if source is None:
        try:
            source = cache[str(full)] = SourceFile(full)
        except OSError:
            return ""
    start = max(1, (finding.get("line_start") or 1) - around)
    end = min(len(source.lines), (finding.get("line_end") or finding.get("line_start") or 1) + around)
    return "\n".join(f"{n:>5} | {source.lines[n - 1][:300]}" for n in range(start, end + 1))


# ---------------------------------------------------------------- clustering

STOP = {"the", "and", "for", "that", "this", "with", "from", "when", "which", "will", "can", "are", "not",
        "but", "into", "its", "has", "have", "was", "been", "then", "than", "there", "their", "they", "would",
        "could", "should", "only", "also", "because", "while", "where", "what", "does", "each", "any"}


def terms(text: str) -> set:
    return {w for w in re.findall(r"[a-z_][a-z0-9_]{2,}", text.lower()) if w not in STOP}


def similarity(a: dict, b: dict) -> float | None:
    """How alike two findings' wording is, or None when they cannot be the same defect."""
    if a["path"] != b["path"]:
        return None
    sa, ea = a.get("line_start"), a.get("line_end") or a.get("line_start")
    sb, eb = b.get("line_start"), b.get("line_end") or b.get("line_start")
    if sa and sb:
        if sa > eb + LINE_TOLERANCE or sb > ea + LINE_TOLERANCE:
            return None
    ta = terms(a["title"] + " " + a["evidence"])
    tb = terms(b["title"] + " " + b["evidence"])
    overlap = len(ta & tb) / max(1, len(ta | tb))
    if sa and sb:
        # Nearby lines are not enough, and neither is a shared category: two different defects in
        # one function would merge into one issue with false 2/2 agreement and skip cross-exam.
        # Real duplicates share wording (0.16-0.24 in a live run); a shared category lowers the bar a little.
        bar = 0.08 if a["category"] == b["category"] else 0.12
    else:
        bar = 0.3                    # no lines on one side: only clearly the same text
    return overlap if overlap >= bar else None


def similar(a: dict, b: dict) -> bool:
    return similarity(a, b) is not None


def cluster(findings: list[dict]) -> list[dict]:
    """Union the findings that describe the same defect. Returns issue clusters."""
    parent = list(range(len(findings)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # Closest pairs first, and an issue never takes two findings from one reviewer: that reviewer has
    # already said they are different defects. Live run, three families: SQL injection and a missing
    # tenant filter on the same lines were each reported separately by every reviewer, and merged into
    # one issue that kept only one title.
    pairs = sorted(((score, i, j) for i in range(len(findings)) for j in range(i + 1, len(findings))
                    if (score := similarity(findings[i], findings[j])) is not None), key=lambda p: -p[0])
    seats = [{f.get("seat") or ("finding", i)} for i, f in enumerate(findings)]
    for _, i, j in pairs:
        ri, rj = root(i), root(j)
        if ri != rj and not (seats[ri] & seats[rj]):
            parent[rj] = ri
            seats[ri] |= seats[rj]
    groups: dict = {}
    for i, f in enumerate(findings):
        groups.setdefault(root(i), []).append(f)
    issues = []
    for members in groups.values():
        lead = sorted(members, key=lambda f: (SEVERITY_RANK[f["severity"]],
                                              0 if f["anchor"] == "anchored" else 1,
                                              -len(f["evidence"])))[0]
        seats = sorted({f["seat"] for f in members})
        severities = sorted({f["severity"] for f in members}, key=SEVERITY_RANK.get)
        lines = [f["line_start"] for f in members if f.get("line_start")]
        ends = [f.get("line_end") or f["line_start"] for f in members if f.get("line_start")]
        issues.append({
            "title": lead["title"], "severity": lead["severity"], "severity_spread": severities,
            "category": lead["category"], "path": lead["path"],
            "line_start": min(lines) if lines else None, "line_end": max(ends) if ends else None,
            "quote": lead.get("quote", ""), "evidence": lead["evidence"], "fix": lead["fix"],
            "found_by": seats, "members": [f["id"] for f in members],
            "anchor": "anchored" if any(f["anchor"] == "anchored" for f in members) else lead["anchor"],
        })
    return issues


def score(issue: dict, reviewers: int) -> dict:
    """Confidence from independent agreement and cross-examination. Never from the guest's own say-so."""
    agree = len(issue["found_by"])
    exam = issue.get("cross_exam") or {}
    verdict = exam.get("verdict")
    if verdict == "refuted":
        label = "disputed"
    elif agree >= 2 or (verdict == "confirmed" and issue["anchor"] in ("anchored", "moved")):
        label = "high"
    elif verdict == "confirmed" or (issue["anchor"] in ("anchored", "moved") and verdict != "uncertain"):
        label = "medium"
    else:
        label = "low"
    issue["agreement"] = f"{agree}/{reviewers}"
    issue["confidence"] = label
    return issue


CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2, "disputed": 3}


def order(issues: list[dict]) -> list[dict]:
    issues.sort(key=lambda i: (CONFIDENCE_RANK.get(i.get("confidence"), 9) == 3,
                               SEVERITY_RANK[i["severity"]], CONFIDENCE_RANK.get(i.get("confidence"), 9),
                               -len(i["found_by"]), i["path"], i.get("line_start") or 0))
    for n, issue in enumerate(issues, 1):
        issue["id"] = f"RT-{n:03d}"
    return issues


# ---------------------------------------------------------------- cross-examination

def parse_cross_exam(answer: str) -> dict:
    """{issue_id: {verdict, reason}} from a verifier's answer. Unknown verdicts become uncertain."""
    value = extract_json(answer) or {}
    rows = value.get("verdicts") if isinstance(value, dict) else None
    out = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not row.get("id"):
            continue
        verdict = _str(row.get("verdict"), 20).lower()
        verdict = {"confirm": "confirmed", "true": "confirmed", "valid": "confirmed",
                   "refute": "refuted", "false": "refuted", "invalid": "refuted",
                   "unsure": "uncertain"}.get(verdict, verdict)
        if verdict not in ("confirmed", "refuted", "uncertain"):
            verdict = "uncertain"
        out[_str(row["id"], 40)] = {"verdict": verdict, "reason": _str(row.get("reason"), 1500)}
    return out
