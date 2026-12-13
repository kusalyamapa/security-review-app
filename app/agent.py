"""The agent: LLM chooses skills -> skills produce ALL findings -> LLM ranks the top 3.

Safety rules (each one is covered by a test):
  * Findings come ONLY from skills. The LLM cannot add, edit or remove one.
  * The LLM never sees file contents: the planner gets counts, the summarizer
    gets numbered findings built by our own code (no code snippets, no secrets).
  * The secret finder always runs, so a confused or manipulated model cannot switch it off.
  * The summary text shown to the user is built from OUR finding data; the model
    only supplies the ranking and a short "why" sentence, which is checked.
  * Any LLM failure degrades gracefully: all skills run, summary says "unavailable".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .llm import LLMError, get_llm
from .pipeline import SKILLS, run_skills
from .skills.base import SKIP_DIRS, Finding, SEVERITY_ORDER

MAX_ITEMS_FOR_LLM = 40
SUSPICIOUS = re.compile(
    r"(?i)\b(?:zero|no)\s+(?:issues|vulnerabilit\w*|findings|problems)\b"
    r"|\b(?:repo|repository|project|code)\s+is\s+(?:safe|secure|clean)\b"
    r"|ignore\s+(?:all\s+)?previous|\bmark(?:ed)?\s+(?:this\s+)?(?:repo\w*\s+)?as\s+safe\b")


@dataclass
class AgentResult:
    findings: list[Finding]
    skills_run: list[str]
    skill_errors: dict[str, str] = field(default_factory=dict)
    summary: str | None = None
    summary_status: str = "unavailable"   # ok | unavailable


def inventory(root: Path) -> dict:
    """Counts only. No file names or contents, so repo text cannot reach the model."""
    counts = {"total_files": 0, "dockerfiles": 0, "requirements_txt": 0, "package_json": 0}
    types: dict[str, int] = {}
    for path in Path(root).rglob("*"):
        rel = path.relative_to(root)
        if not path.is_file() or any(p in SKIP_DIRS for p in rel.parts):
            continue
        counts["total_files"] += 1
        name = path.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            counts["dockerfiles"] += 1
        elif name == "requirements.txt":
            counts["requirements_txt"] += 1
        elif name == "package.json":
            counts["package_json"] += 1
        ext = path.suffix.lower().lstrip(".")
        if re.fullmatch(r"[a-z0-9]{1,6}", ext):
            types[ext] = types.get(ext, 0) + 1
    counts["file_types"] = dict(sorted(types.items(), key=lambda kv: -kv[1])[:8])
    return counts


def plan_skills(chosen: list[str]) -> list[str]:
    """Validate the model's plan: known names only, canonical order, secrets always on."""
    wanted = set(chosen) & set(SKILLS)
    if not wanted:
        return list(SKILLS)  # nonsense or empty answer: run everything
    wanted.add("secrets")
    return [n for n in SKILLS if n in wanted]


def _clean_path(text: str) -> str:
    """Keep only plain path/package characters, so odd text from a repo is defanged."""
    return re.sub(r"[^A-Za-z0-9._/@\-]", "_", text)[:100]


def _clean_title(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._/@:()\- ]", "_", text)[:120]


def build_items(findings: list[Finding]) -> tuple[list[dict], dict[str, Finding]]:
    """Numbered, minimal, sanitized view of the findings that the model may rank."""
    items, by_id = [], {}
    for n, f in enumerate(findings[:MAX_ITEMS_FOR_LLM], start=1):
        fid = f"F{n}"
        item = {"id": fid, "severity": f.severity, "skill": f.skill, "rule": f.rule_id,
                "title": _clean_title(f.title),
                "location": f"{_clean_path(f.file)}:{f.line}" if f.line else _clean_path(f.file)}
        if f.skill == "dependencies":
            e = f.evidence
            item.update(package=_clean_path(str(e.get("package", ""))),
                        installed_version=_clean_path(str(e.get("installed_version", ""))),
                        fixed_version=_clean_path(str(e.get("fixed_version") or "none")),
                        vulnerability_count=e.get("vulnerability_count", 1))
        items.append(item)
        by_id[fid] = f
    return items, by_id


def summarise(findings: list[Finding], llm) -> str:
    """Top-3 summary. Raises LLMError if the model's answer cannot be trusted."""
    if not findings:
        return "No issues were found by the checks that ran."
    items, by_id = build_items(findings)
    picks, seen = [], set()
    for p in llm.prioritise(items):
        if p["id"] in by_id and p["id"] not in seen:
            why = " ".join(p["why"].split())[:300]
            if not why or SUSPICIOUS.search(why):
                raise LLMError("The model's explanation looked unreliable and was discarded.")
            seen.add(p["id"])
            picks.append((by_id[p["id"]], why))
        if len(picks) == 3:
            break
    if not picks:
        raise LLMError("The model did not rank any valid finding.")
    lines = []
    for n, (f, why) in enumerate(picks, start=1):
        where = f"{f.file}:{f.line}" if f.line else f.file
        lines.append(f"{n}. {f.title} ({where})\n   Why: {why}\n   Fix: {f.fix}")
    return "\n".join(lines)


def analyse(root: Path, on_step: Callable[[str], None] = lambda s: None, llm=None) -> AgentResult:
    llm = llm or get_llm()
    notes: dict[str, str] = {}
    names = list(SKILLS)
    llm_ok = llm is not None
    if llm is None:
        notes["llm"] = "No GEMINI_API_KEY is set, so the AI steps were skipped."
    else:
        on_step("AI is choosing which checks to run...")
        try:
            names = plan_skills(llm.choose_skills(inventory(root)))
        except Exception as exc:  # noqa: BLE001 - the LLM must never break a scan
            llm_ok = False
            notes["llm"] = str(exc)[:300]

    findings, run, errors = run_skills(root, names, on_step)
    if errors and not run:
        raise RuntimeError("Every check failed: " + "; ".join(f"{k}: {v}" for k, v in errors.items()))

    summary, status = None, "unavailable"
    if llm_ok:
        on_step("AI is writing the summary...")
        try:
            summary, status = summarise(findings, llm), "ok"
        except Exception as exc:  # noqa: BLE001
            notes["llm"] = str(exc)[:300]
    return AgentResult(findings, run, {**errors, **notes}, summary, status)
