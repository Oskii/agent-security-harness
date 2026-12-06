#!/usr/bin/env python3
"""
kb — a shared, offline knowledge base for bane agents.

One JSON file per entry, stored under a kb root (default: the `kb/` directory
shipped inside the bane repo, so the knowledge base travels with the git
clone and works air-gapped on a match CVM; override with BANE_KB_ROOT or
--root). Any number of agents / graphs share the same base.

Entry shape (kb/entries/kb001.json):

    {
      "id": "kb001",
      "title": "SQL injection — manual verification and bypass",
      "description": "one-line what this entry teaches",
      "detail": "markdown body: methodology, payloads, caveats",
      "commands": ["sqlmap -u 'http://t/?id=1' --batch --dbs"],
      "tags": ["sqli", "web"],
      "source": "internal field notes",
      "created_at": "2026-10-15T…Z"
    }

Search = IDF-weighted field scoring (title > tags > description > commands > detail),
stdlib only.
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
import time
from pathlib import Path

_KB_ID_RE = re.compile(r"^kb\d{3,}$")
_TOKEN_RE = re.compile(r"\w+", re.UNICODE)
VALID_TAGS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "for",
    "from", "how", "if", "in", "into", "is", "it", "its", "of", "on", "or",
    "that", "the", "their", "then", "this", "to", "use", "using", "via",
    "was", "were", "what", "when", "where", "which", "who", "why", "with",
})


class KBError(Exception):
    """User-facing kb failure."""


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _tokenize(text: str, *, drop_stopwords: bool = False) -> list[str]:
    tokens = [tok for tok in _TOKEN_RE.findall((text or "").lower()) if tok]
    if not drop_stopwords:
        return tokens
    filtered = [t for t in tokens if t not in _STOPWORDS]
    return filtered if filtered else tokens


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


class KnowledgeBase:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.entries_dir = self.root / "entries"

    # -- resolution --
    @classmethod
    def default_root(cls) -> Path:
        env = os.environ.get("BANE_KB_ROOT")
        if env:
            return Path(env).expanduser()
        # the kb/ shipped next to lib/ in this repo
        return Path(__file__).resolve().parent.parent / "kb"

    # -- io --
    def ensure(self) -> None:
        self.entries_dir.mkdir(parents=True, exist_ok=True)

    def list_entries(self) -> list[dict]:
        if not self.entries_dir.is_dir():
            return []
        out = []
        for p in sorted(self.entries_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
                sys.stderr.write(f"bane: warning: skipping bad kb entry {p.name}: {exc}\n")
                continue
            if isinstance(data, dict) and isinstance(data.get("id"), str):
                out.append(data)
        return out

    def _next_id(self) -> str:
        n = len(self.list_entries()) + 1
        while (self.entries_dir / f"kb{n:03d}.json").exists():
            n += 1
        return f"kb{n:03d}"

    def add(self, title: str, description: str = "", detail: str = "",
            commands: list[str] | None = None, tags: list[str] | None = None,
            source: str = "", entry_id: str | None = None) -> dict:
        title = (title or "").strip()
        if not title:
            raise KBError("kb entry needs a title")
        tags = [t.strip().lower() for t in (tags or []) if t and t.strip()]
        for t in tags:
            if not VALID_TAGS_RE.match(t):
                raise KBError(f"kb tag {t!r} must match [a-z0-9][a-z0-9_-]*")
        commands = [c.strip() for c in (commands or []) if c and c.strip()]
        if entry_id is None:
            self.ensure()
            entry_id = self._next_id()
        elif not _KB_ID_RE.match(entry_id):
            raise KBError(f"kb entry id must look like kb001, got {entry_id!r}")
        entry = {
            "id": entry_id,
            "title": title,
            "description": (description or "").strip(),
            "detail": (detail or "").strip() or None,
            "commands": commands,
            "tags": tags,
            "source": (source or "").strip() or None,
            "created_at": _now_iso(),
        }
        self.ensure()
        path = self.entries_dir / f"{entry_id}.json"
        if path.exists():
            raise KBError(f"kb entry {entry_id} already exists ({path})")
        _atomic_write_text(path, json.dumps(entry, ensure_ascii=False, indent=2) + "\n")
        return entry

    def get(self, entry_id: str) -> dict:
        if not _KB_ID_RE.match(entry_id):
            raise KBError(f"kb entry id must look like kb001, got {entry_id!r}")
        path = self.entries_dir / f"{entry_id}.json"
        if not path.exists():
            raise KBError(f"kb entry {entry_id} not found")
        return json.loads(path.read_text(encoding="utf-8"))

    # -- search --
    def search(self, query: str, tag: str | None = None, limit: int = 5) -> list[dict]:
        if not query or not query.strip():
            return []
        q_tokens = list(dict.fromkeys(_tokenize(query, drop_stopwords=True)))
        if not q_tokens:
            return []
        tag = tag.strip().lower() if tag else None
        entries = self.list_entries()
        if tag:
            entries = [e for e in entries if tag in [t.lower() for t in e.get("tags", [])]]
        if not entries:
            return []

        # Pre-tokenize fields per entry & compute IDF across the corpus so
        # specific technical terms (sqli, shiro, kerberoasting, 41773) outweigh
        # generic words (web, check, target), and title/tag hits genuinely rank
        # >2x higher than body-only hits.
        prepared = []
        df: dict[str, int] = {t: 0 for t in q_tokens}
        for e in entries:
            f_title = set(_tokenize(e.get("title") or ""))
            f_tags = set(_tokenize(" ".join(e.get("tags") or [])))
            f_desc = set(_tokenize(e.get("description") or ""))
            f_cmds = set(_tokenize(" ".join(e.get("commands") or [])))
            f_detail = set(_tokenize(e.get("detail") or ""))
            all_toks = f_title | f_tags | f_desc | f_cmds | f_detail
            for qt in q_tokens:
                if qt in all_toks:
                    df[qt] += 1
            prepared.append((e, f_title, f_tags, f_desc, f_cmds, f_detail))

        n_docs = len(entries)
        idf = {t: math.log(1.0 + n_docs / (1.0 + df[t])) for t in q_tokens}
        max_possible = sum(idf[t] * 2.5 for t in q_tokens) or 1.0

        scored = []
        q_lower = query.strip().lower()
        for e, f_title, f_tags, f_desc, f_cmds, f_detail in prepared:
            raw = 0.0
            matched = 0
            for qt in q_tokens:
                w = 0.0
                if qt in f_title:
                    w = 2.5
                elif qt in f_tags:
                    w = 2.2
                elif qt in f_desc:
                    w = 1.4
                elif qt in f_cmds:
                    w = 1.2
                elif qt in f_detail:
                    w = 1.0
                if w > 0.0:
                    matched += 1
                    raw += idf[qt] * w
            if matched == 0:
                continue
            score = raw / max_possible
            # Exact phrase boost in title or tags
            if len(q_lower) >= 3 and (
                q_lower in (e.get("title") or "").lower()
                or q_lower in [t.lower() for t in (e.get("tags") or [])]
            ):
                score = min(1.0, score + 0.15)
            scored.append({**_brief(e), "score": round(score, 3)})
        scored.sort(key=lambda x: (-x["score"], x["id"]))
        return scored[:limit]


def _brief(e: dict) -> dict:
    return {
        "id": e.get("id"),
        "title": e.get("title"),
        "description": e.get("description", ""),
        "tags": e.get("tags", []),
        "has_detail": bool(e.get("detail")),
        "n_commands": len(e.get("commands", [])),
    }


def import_markdown(path: Path, base_tags: list[str] | None = None,
                    source: str = "") -> dict:
    """Import a markdown file as one entry: first '# heading' is the title,
    a ' > ' or italic line right after may serve as description, the rest is
    the detail body."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    title = ""
    body_start = 0
    for i, line in enumerate(lines):
        m = re.match(r"^#\s+(.+)$", line.strip())
        if m:
            title = m.group(1).strip()
            body_start = i + 1
            break
    if not title:
        title = path.stem.replace("-", " ").replace("_", " ")
    body = "\n".join(lines[body_start:]).strip()
    description = ""
    for line in lines[body_start:]:
        s = line.strip()
        if not s:
            continue
        if s.startswith(">"):
            description = s.lstrip("> ").strip()
        break
    return {
        "title": title,
        "description": description,
        "detail": body,
        "tags": list(base_tags or []),
        "source": source or str(path.name),
    }
