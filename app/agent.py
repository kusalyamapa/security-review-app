"""The agent. PLACEHOLDER for the backend step: runs every skill, no LLM yet.

The next step replaces `analyse` with a Gemini-driven version that chooses
the skills and writes the summary. The return type stays the same.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .pipeline import SKILLS, run_skills
from .skills.base import Finding


@dataclass
class AgentResult:
    findings: list[Finding]
    skills_run: list[str]
    skill_errors: dict[str, str] = field(default_factory=dict)
    summary: str | None = None
    summary_status: str = "unavailable"   # ok | unavailable


def analyse(root: Path, on_step: Callable[[str], None] = lambda s: None) -> AgentResult:
    findings, run, errors = run_skills(root, list(SKILLS), on_step)
    if errors and not run:
        raise RuntimeError("Every check failed: " + "; ".join(f"{k}: {v}" for k, v in errors.items()))
    return AgentResult(findings, run, errors)
