"""Runs skills on an unpacked repo and cleans up their combined output."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from .skills.base import Finding, SEVERITY_ORDER
from .skills.config import check_config
from .skills.dependencies import check_dependencies
from .skills.secrets import find_secrets

SKILLS: dict[str, Callable[[Path], list[Finding]]] = {
    "secrets": find_secrets,
    "config": check_config,
    "dependencies": check_dependencies,
}
SKILL_LABELS = {"secrets": "secret finder", "config": "Dockerfile config checker",
                "dependencies": "dependency checker"}


def dedupe(findings: list[Finding]) -> list[Finding]:
    """The secret finder and the config checker both flag `ENV PASSWORD=...`.
    Keep the secret finder's version (it carries the masked value)."""
    secret_lines = {(f.file, f.line) for f in findings if f.skill == "secrets"}
    return [f for f in findings
            if not (f.skill == "config" and f.rule_id == "env-secret" and (f.file, f.line) in secret_lines)]


def run_skills(root: Path, names: list[str], on_step: Callable[[str], None] = lambda s: None):
    """Run the named skills. One skill failing must not kill the whole scan.

    Returns (findings, skills_run, skill_errors).
    """
    findings: list[Finding] = []
    run: list[str] = []
    errors: dict[str, str] = {}
    for name in names:
        if name not in SKILLS:
            continue  # ignore unknown names (e.g. from a confused LLM)
        on_step(f"Running {SKILL_LABELS[name]}...")
        try:
            findings.extend(SKILLS[name](root))
            run.append(name)
        except Exception as exc:  # noqa: BLE001 - isolate any skill failure
            errors[name] = f"{type(exc).__name__}: {exc}"[:300]
    findings = dedupe(findings)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line or 0))
    return findings, run, errors
