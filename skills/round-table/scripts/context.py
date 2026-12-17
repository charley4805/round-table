"""Context controller: decide what every reviewer reads beyond the changed files, within a budget.

Standard library only, Python 3.10+. Nothing here calls a model.

- A repo map (symbols defined and identifiers referenced per file) is built from tracked files and
  cached per file content (git blob id), so only changed files are re-read on later runs.
- From the change it finds the symbols that were touched, then the files that reference them
  (callers) and the files that touch the same risky surface (auth, tenancy, data writes...).
- Changed files are ordered by risk, so the riskiest diffs get the brief's budget first.
- The same context goes to every reviewer, so their opinions stay independent.
- What was left out is recorded, so the report can say what was not reviewed.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import secure  # noqa: E402

CODE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".php",
                 ".cs", ".rs", ".swift", ".scala", ".sql", ".dart", ".vue", ".svelte"}
MAX_MAP_FILES = 8000
MAX_FILE_BYTES = 400_000
DEFINES = [
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:def|class|function\*?|func|fn|interface|type|struct|"
               r"enum|trait|impl)\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]{2,})", re.M),
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]{2,})\s*=\s*(?:async\s*)?(?:\(|function)", re.M),
    re.compile(r"^\s*(?:public|private|protected|internal)\s+(?:static\s+|final\s+|async\s+|override\s+)*"
               r"[\w<>\[\],.?]+\s+([A-Za-z_][A-Za-z0-9_]{2,})\s*\(", re.M),
    re.compile(r"^\s*create\s+(?:or\s+replace\s+)?(?:table|view|function|procedure)\s+(?:if\s+not\s+exists\s+)?"
               r"[\w.\"]*?([A-Za-z_][A-Za-z0-9_]{2,})\"?\s*[(\s]", re.M | re.I),
]
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
# Single-token credential shapes (AWS, GitHub, Slack, Google, Twilio...). A string literal holding a
# key would otherwise be kept as a "reference" and written to the on-disk repo map.
SECRET_TOKEN = re.compile("|".join(f"(?:{p.pattern})" for kind, p in secure.SECRET_PATTERNS
                                   if kind not in ("password-assignment", "connection-string",
                                                   "private-key", "slack-webhook")))
MAP_VERSION = 2
COMMON = {"self", "this", "None", "True", "False", "null", "undefined", "return", "const", "function", "class",
          "import", "from", "export", "default", "async", "await", "string", "number", "boolean", "print",
          "len", "range", "list", "dict", "Error", "Exception", "console", "require", "module", "exports",
          "test", "tests", "main", "init", "__init__", "value", "data", "result", "args", "kwargs", "options"}
RISK = [
    (r"auth|login|session|token|jwt|oauth|password|credential|secret|api[_-]?key", 5, "auth/credentials"),
    (r"permission|role|rbac|acl|authori[sz]|policy|scope|can_|is_admin|admin", 5, "authorization"),
    (r"tenant|org_id|organization|orgid|account_id|workspace_id|customer_id", 5, "tenancy"),
    (r"patient|phi|hipaa|ehr|fhir|diagnos|medical|health", 4, "health data"),
    (r"\bsql\b|query|execute|cursor|raw\(|migration|schema|alter table|drop |delete from|update .* set", 4, "data writes"),
    (r"payment|billing|invoice|stripe|charge", 4, "money"),
    (r"encrypt|decrypt|hash|crypto|hmac|signature|verify", 4, "crypto"),
    (r"subprocess|exec\(|eval\(|shell|os\.system|pickle|yaml\.load|deserializ", 4, "code execution"),
    (r"upload|download|file|path|open\(", 2, "file I/O"),
    (r"lock|mutex|thread|async|concurren|race|retry|queue|transaction", 3, "concurrency"),
    (r"fetch\(|requests\.|http|url|webhook|redirect", 2, "network"),
    (r"log(ger)?\.|print\(|console\.log", 1, "logging"),
]
RISK_RE = [(re.compile(p, re.I), w, label) for p, w, label in RISK]


def _cache_dir(home: Path, repo: Path) -> Path:
    key = hashlib.sha256(str(repo.resolve()).encode()).hexdigest()[:16]
    folder = Path(home) / "cache" / key
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def tracked_files(repo: Path) -> dict:
    """{path: blob id} for tracked files, plus untracked ones (id from content)."""
    out = {}
    try:
        listing = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=repo, capture_output=True, timeout=60).stdout
        for row in listing.split(b"\0"):
            if not row:
                continue
            meta, _, name = row.partition(b"\t")
            parts = meta.split()
            if len(parts) >= 2:
                out[name.decode("utf-8", errors="replace")] = parts[1].decode()
        extra = subprocess.run(["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=repo,
                               capture_output=True, timeout=60).stdout
        for name in extra.split(b"\0"):
            if name:
                out[name.decode("utf-8", errors="replace")] = "untracked"
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def _head(path: Path) -> bytes:
    """At most MAX_FILE_BYTES of a file, without reading the rest into memory."""
    with open(path, "rb") as fh:
        return fh.read(MAX_FILE_BYTES)


def _content_id(repo: Path, path: str, blob: str) -> str:
    """The blob id, unless the working copy differs (then a hash of what is on disk)."""
    full = repo / path
    try:
        data = _head(full)
    except OSError:
        return ""
    header = f"blob {len(data)}\0".encode()
    if blob != "untracked" and hashlib.sha1(header + data).hexdigest() == blob:
        return blob
    return "w" + hashlib.sha1(data).hexdigest()


def risk_of(text: str) -> tuple[int, list[str]]:
    score, labels = 0, []
    for pattern, weight, label in RISK_RE:
        hits = len(pattern.findall(text))
        if hits:
            score += weight * min(hits, 5)
            labels.append(label)
    return score, labels


def analyse(text: str) -> dict:
    defs = set()
    for pattern in DEFINES:
        defs |= set(pattern.findall(text))
    defs = {d for d in defs if d not in COMMON}
    refs = {w for w in IDENT.findall(text) if w not in COMMON and not SECRET_TOKEN.search(w)} - defs
    score, labels = risk_of(text)
    return {"defs": sorted(defs)[:400], "refs": sorted(refs)[:3000], "risk": score, "risk_labels": labels}


def repo_map(repo: Path, home: Path, ignored=None, stats: dict | None = None) -> dict:
    """{path: {defs, refs, risk, risk_labels, id}} for code files, cached by content. Ignored files
    are never read or cached. `stats` (if given) receives how many code files the cap left out."""
    repo = Path(repo).resolve()
    cache_file = _cache_dir(home, repo) / "map.json"
    try:
        cache = json.loads(cache_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {}
    files = {p: b for p, b in tracked_files(repo).items()
             if Path(p).suffix.lower() in CODE_SUFFIXES and not (ignored and ignored(p))}
    if stats is not None:
        stats["mapped_limit"] = MAX_MAP_FILES
        stats["not_mapped"] = max(0, len(files) - MAX_MAP_FILES)
    out, changed = {}, False
    for path, blob in list(files.items())[:MAX_MAP_FILES]:
        cid = _content_id(repo, path, blob)
        if not cid:
            continue
        hit = cache.get(path)
        if isinstance(hit, dict) and hit.get("id") == cid and hit.get("v") == MAP_VERSION:
            out[path] = hit
            continue
        try:
            text = _head(repo / path).decode("utf-8", errors="replace")
        except OSError:
            continue
        out[path] = {**analyse(text), "id": cid, "v": MAP_VERSION}
        changed = True
    if changed or set(cache) != set(out):
        # Unique temp name and 0600 (private_write): two runs can share a home, and the cache is
        # only an optimisation, so failing to save it never stops a review.
        try:
            secure.private_write(cache_file, json.dumps(out))
        except OSError:
            pass
    return out


def _def_on(line: str):
    for pattern in DEFINES:
        m = pattern.search(line)
        if m:
            return m.group(1)
    return None


def touched_symbols(diff: str, defs: list[str]) -> set:
    """Symbols whose definition or body the diff touches: the enclosing definition of every changed
    line (from the hunk header or the nearest definition above it), plus defined names on changed lines."""
    known, touched, current = set(defs), set(), None
    for line in diff.splitlines():
        if line.startswith(("+++", "---")):
            continue
        if line.startswith("@@"):
            current = _def_on(line.split("@@")[-1]) if line.count("@@") >= 2 else None
            continue
        body = line[1:] if line[:1] in "+- " else line
        name = _def_on(body)
        if name:
            current = name
        if line[:1] in "+-":
            if current:
                touched.add(current)
            touched |= {w for w in IDENT.findall(body) if w in known}
    return touched & known if known else touched


def plan(repo: Path, home: Path, sc: dict, ignored, max_related: int = 12) -> dict:
    """The context every reviewer gets for this scope.

    Returns {order: changed files riskiest first, related: [{path, why, symbols, risk}],
             omitted: [{path, why}], risk: {path: {score, labels}}}.
    """
    repo = Path(repo).resolve()
    map_stats: dict = {}
    rmap = repo_map(repo, home, ignored, map_stats)
    changed = list(sc["files"])
    risk = {}
    for path in changed:
        entry = rmap.get(path)
        if entry is None:
            try:
                entry = analyse(_head(repo / path).decode("utf-8", errors="replace"))
            except OSError:
                entry = {"risk": 0, "risk_labels": [], "defs": []}
        diff_score, diff_labels = risk_of(sc.get("diffs", {}).get(path, ""))
        risk[path] = {"score": entry["risk"] + 2 * diff_score,
                      "labels": sorted(set(entry["risk_labels"]) | set(diff_labels))}
    order = sorted(changed, key=lambda p: -risk[p]["score"])
    if sc.get("kind") == "plan":
        return {"order": changed, "related": [], "omitted": [], "risk": risk}

    symbols = {}
    for path in changed:
        defs = (rmap.get(path) or {}).get("defs", [])
        for s in touched_symbols(sc.get("diffs", {}).get(path, ""), defs):
            symbols.setdefault(s, path)
    candidates = {}
    changed_set = set(changed)
    for path, entry in rmap.items():
        if path in changed_set or ignored(path):
            continue
        refs = set(entry["refs"])           # once per file, not once per symbol
        used = sorted(s for s in symbols if s in refs)
        if used:
            why = "calls or uses " + ", ".join(used[:4]) + (" …" if len(used) > 4 else "")
            candidates[path] = {"path": path, "why": why, "symbols": used,
                                "score": 10 * len(used) + entry["risk"], "risk": entry["risk_labels"]}
    # Shared risky surface: files that share a high-risk label with the change and its vocabulary.
    change_labels = {l for p in changed for l in risk[p]["labels"]} & {"authorization", "tenancy", "auth/credentials",
                                                                        "data writes", "money", "crypto"}
    change_words = {w for p in changed for w in (rmap.get(p) or {}).get("defs", [])}
    for path, entry in rmap.items():
        if path in changed_set or path in candidates or ignored(path) or not change_labels:
            continue
        shared = change_labels & set(entry["risk_labels"])
        overlap = change_words & set(entry["refs"])
        if shared and overlap:
            candidates[path] = {"path": path, "why": "same " + "/".join(sorted(shared)) + " surface",
                                "symbols": sorted(overlap)[:4], "score": entry["risk"] + len(overlap),
                                "risk": entry["risk_labels"]}
    ranked = sorted(candidates.values(), key=lambda c: -c["score"])
    related = [{k: c[k] for k in ("path", "why", "symbols", "risk")} for c in ranked[:max_related]]
    omitted = [{"path": c["path"], "why": c["why"]} for c in ranked[max_related:max_related + 50]]
    if map_stats.get("not_mapped"):
        # Said out loud: the caller search did not cover the whole repository.
        omitted.append({"path": f"({map_stats['not_mapped']} code files)",
                        "why": f"beyond the {map_stats['mapped_limit']}-file repo map, so callers there were not searched"})
    return {"order": order, "related": related, "omitted": omitted, "risk": risk}


def brief_section(ctx: dict, repo: Path) -> str:
    """Markdown for the review brief: identical for every reviewer."""
    lines = []
    flagged = [(p, r) for p, r in ctx["risk"].items() if r["labels"]]
    if flagged:
        lines += ["## Risk surface (from the change itself)"]
        lines += [f"- {p}: {', '.join(r['labels'])}" for p, r in sorted(flagged, key=lambda x: -x[1]["score"])[:15]]
    if ctx["related"]:
        lines += ["", "## Related code to check (not changed, but affected)",
                  "Open these where the change could break them: callers of changed symbols and code on the same "
                  "risky surface. Report defects there only if the change causes or exposes them."]
        lines += [f"- {(Path(repo) / r['path']).as_posix()} — {r['why']}" for r in ctx["related"]]
    return "\n".join(lines).strip()
