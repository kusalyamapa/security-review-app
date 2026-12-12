"""Shared building blocks for all skills.

A skill is a plain Python function: it takes the path of an unpacked repo
and returns a list of Finding objects. No LLM is involved in any skill.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Folders we never scan: version control, installed packages, zip metadata.
SKIP_DIRS = {".git", "node_modules", "__MACOSX", ".venv", "venv", "__pycache__"}
MAX_FILE_BYTES = 1_000_000  # ignore files bigger than 1 MB


@dataclass
class Finding:
    skill: str          # which skill produced it: "secrets", "config", "dependencies"
    rule_id: str        # stable id of the rule, e.g. "aws-access-key"
    severity: str       # critical | high | medium | low
    title: str          # short human-readable title
    file: str           # path relative to the repo root, with forward slashes
    line: int | None    # 1-based line number, if applicable
    evidence: dict = field(default_factory=dict)  # extra details (masked value, package, CVE...)
    fix: str = ""       # suggested fix

    def to_dict(self) -> dict:
        return asdict(self)


def iter_text_files(root: Path) -> Iterator[tuple[Path, str]]:
    """Yield (relative_path, text) for every readable text file under root."""
    root = Path(root)
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or path.name == ".DS_Store":
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data:  # binary file
            continue
        yield rel, data.decode("utf-8", errors="replace")
