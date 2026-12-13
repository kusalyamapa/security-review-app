"""Secret finder skill: hard-coded keys, tokens and passwords.

Design choice: specific, well-known patterns first, then one conservative
generic rule (a secret-looking NAME assigned a real-looking VALUE).
We deliberately do NOT use "any long random string" / entropy detection,
because that flags harmless things such as checksums (see notes-app).

The full secret is never stored or returned: only a masked value.
"""
from __future__ import annotations

import re
from pathlib import Path

from .base import Finding, iter_text_files

# (rule_id, severity, title, regex, group holding the secret value)
SPECIFIC_RULES = [
    ("aws-access-key", "high", "AWS access key ID",
     re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ("aws-secret-key", "high", "AWS secret access key",
     re.compile(r"(?i)aws_?secret_?access_?key\w*\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})\b"), 1),
    ("stripe-live-key", "critical", "Stripe live secret key",
     re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b"), 1),
    ("stripe-test-key", "medium", "Stripe test secret key",
     re.compile(r"\b((?:sk|rk)_test_[0-9a-zA-Z]{16,})\b"), 1),
    ("github-token", "high", "GitHub token",
     re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1),
    ("google-api-key", "high", "Google API key",
     re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    ("slack-token", "high", "Slack token",
     re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"), 1),
    ("private-key", "critical", "Private key committed",
     re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"), 1),
    ("db-url-password", "high", "Password inside a connection string",
     re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@\"']+:([^\s@/\"']+)@"), 1),
]

# NAME that suggests a secret, then = or :, then a quoted value or a bare value.
GENERIC_RULE = re.compile(
    r"(?i)\b[A-Za-z0-9_.\-]*"
    r"(?:password|passwd|secret|token|api_?key|private_?key)"
    r"[A-Za-z0-9_.\-]*\s*[=:]\s*"
    r"(?:[\"']([^\"'\s]{6,})[\"']|([^\s\"'#,;]{6,}))"
)

# Values that are clearly placeholders or references, not real secrets.
PLACEHOLDER_HINTS = ("change", "your", "example", "xxx", "placeholder", "dummy",
                     "sample", "todo", "replace", "secret-here", "none", "null")
REFERENCE_CHARS = set("([{$<%)")  # os.environ[...], ${VAR}, <token>, getenv(...)

# In these files a real secret must be a quoted string. An UNQUOTED value such as
# `Client(api_key=api_key)` or `self.password = password` is code, not a secret.
# (Found by running the scanner on its own source code.)
CODE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php",
                   ".cs", ".rs", ".kt", ".swift", ".c", ".cc", ".cpp", ".h"}


def mask(value: str) -> str:
    """Hide most of a secret. Never return the whole value."""
    if len(value) >= 16:
        return value[:4] + "*" * 8 + value[-2:]
    if len(value) >= 8:
        return value[:2] + "*" * 6
    return "*" * 8


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(h in low for h in PLACEHOLDER_HINTS) or any(c in REFERENCE_CHARS for c in value)


def scan_text(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    is_code = Path(rel_path).suffix.lower() in CODE_EXTENSIONS
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 2000:  # minified or generated line: skip
            continue
        taken: list[tuple[int, int]] = []  # spans already reported on this line

        def overlaps(span):
            return any(span[0] < t[1] and t[0] < span[1] for t in taken)

        def add(rule_id, severity, title, value, span, fix):
            taken.append(span)
            masked = mask(value)
            snippet = (line[:span[0]] + masked + line[span[1]:]).strip()[:200]
            findings.append(Finding(
                skill="secrets", rule_id=rule_id, severity=severity, title=title,
                file=rel_path, line=lineno,
                evidence={"masked_value": masked, "snippet": snippet},
                fix=fix))

        for rule_id, severity, title, regex, grp in SPECIFIC_RULES:
            for m in regex.finditer(line):
                if rule_id == "private-key":  # the header itself is not secret
                    add(rule_id, severity, title, "-" * 8, m.span(grp),
                        "Remove the key from the repo, rotate it, load it at runtime.")
                else:
                    add(rule_id, severity, title, m.group(grp), m.span(grp),
                        "Revoke and rotate this credential, then load it from an "
                        "environment variable or secret manager.")

        for m in GENERIC_RULE.finditer(line):
            grp = 1 if m.group(1) else 2
            value = m.group(grp)
            if grp == 2 and is_code:  # unquoted value in source code = a variable, not a secret
                continue
            if _is_placeholder(value) or overlaps(m.span(grp)):
                continue
            add("hardcoded-password", "high", "Hard-coded password or token",
                value, m.span(grp),
                "Move this value to an environment variable or secret manager "
                "and rotate it, because it is already in version control.")
    return findings


def find_secrets(root: str | Path) -> list[Finding]:
    """Skill entry point: scan every text file under root."""
    findings: list[Finding] = []
    for rel, text in iter_text_files(Path(root)):
        findings.extend(scan_text(rel.as_posix(), text))
    return findings
