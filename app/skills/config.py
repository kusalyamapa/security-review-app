"""Config checker skill: risky settings in Dockerfiles.

Checks: image tag ":latest" (or no tag), container running as root,
secrets in ENV, and debug mode switched on.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

from .base import Finding, iter_text_files
from .secrets import _is_placeholder, mask

SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api_?key|private_?key)")
DEBUG_NAME = re.compile(r"(?i)(^|_)debug$")
TRUTHY = {"1", "true", "yes", "on", "y"}
ROOT_USERS = {"root", "0", "root:root", "0:0"}


def is_dockerfile(name: str) -> bool:
    low = name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


def parse_instructions(text: str) -> list[tuple[int, str, str]]:
    """Return (line_number, INSTRUCTION, arguments), joining '\\' continuation lines."""
    result, buf, start = [], "", 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start = lineno
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
            continue
        buf += stripped
        parts = buf.split(None, 1)
        result.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        buf = ""
    if buf:
        parts = buf.split(None, 1)
        result.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return result


def parse_env(args: str) -> list[tuple[str, str]]:
    """Parse both 'ENV KEY=value K2=v2' and the old 'ENV KEY value' form."""
    if "=" not in args.split(None, 1)[0]:
        parts = args.split(None, 1)
        return [(parts[0], parts[1].strip().strip("\"'"))] if len(parts) == 2 else []
    try:
        tokens = shlex.split(args)
    except ValueError:
        tokens = args.split()
    return [tuple(t.split("=", 1)) for t in tokens if "=" in t]


def check_dockerfile(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    instructions = parse_instructions(text)
    stage_names: set[str] = set()
    last_from_line, final_user, final_user_line = None, None, None

    def add(rule_id, severity, title, line, evidence, fix):
        findings.append(Finding("config", rule_id, severity, title, rel_path, line, evidence, fix))

    for lineno, ins, args in instructions:
        if ins == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].lower() == "as":
                stage_names.add(tokens[2].lower())
            last_from_line, final_user, final_user_line = lineno, None, None
            skip = (image.lower() == "scratch" or image.lower() in stage_names
                    or "@sha256:" in image or "$" in image)
            if not skip:
                name = image.rsplit("/", 1)[-1]
                tag = name.split(":", 1)[1] if ":" in name else ""
                if tag == "" or tag.lower() == "latest":
                    add("latest-tag", "medium", "Base image uses the 'latest' tag", lineno,
                        {"instruction": f"FROM {image}"},
                        "Pin the base image to a specific version, e.g. python:3.12-slim.")
        elif ins == "USER":
            final_user, final_user_line = args.split()[0] if args.split() else "", lineno
        elif ins == "ENV":
            for key, value in parse_env(args):
                if SECRET_NAME.search(key) and len(value) >= 4 and not _is_placeholder(value):
                    add("env-secret", "high", "Secret stored in ENV", lineno,
                        {"variable": key, "masked_value": mask(value)},
                        "Do not bake secrets into the image. Pass them at runtime "
                        "(docker run --env-file / secrets) and rotate this one.")
                if (DEBUG_NAME.search(key) and value.strip().lower() in TRUTHY) or \
                        (key.upper() in {"FLASK_ENV", "NODE_ENV"} and value.lower() == "development"):
                    add("debug-enabled", "medium", "Debug mode enabled in image", lineno,
                        {"variable": key, "value": value},
                        "Turn debug mode off in production images.")

    if last_from_line is not None:  # the final stage is what actually runs
        if final_user is None:
            add("runs-as-root", "high", "Container runs as root (no USER set)", last_from_line,
                {"instruction": "no USER instruction in final stage"},
                "Create an unprivileged user and add 'USER appuser' before CMD.")
        elif final_user.lower() in ROOT_USERS:
            add("runs-as-root", "high", "Container runs as root", final_user_line,
                {"instruction": f"USER {final_user}"},
                "Switch to an unprivileged user with 'USER appuser'.")
    return findings


def check_config(root: str | Path) -> list[Finding]:
    """Skill entry point: check every Dockerfile under root."""
    findings: list[Finding] = []
    for rel, text in iter_text_files(Path(root)):
        if is_dockerfile(rel.name):
            findings.extend(check_dockerfile(rel.as_posix(), text))
    return findings
