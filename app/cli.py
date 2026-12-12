"""Run all skills on a folder and print the findings (no LLM, no server).

Usage:  python -m app.cli path/to/repo
"""
import sys

from app.skills.base import SEVERITY_ORDER
from app.skills.config import check_config
from app.skills.dependencies import DependencyLookupError, check_dependencies
from app.skills.secrets import find_secrets


def main(path: str) -> None:
    findings = find_secrets(path) + check_config(path)
    try:
        findings += check_dependencies(path)
    except DependencyLookupError as exc:
        print(f"!! dependency check FAILED: {exc}\n")
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line or 0))
    for f in findings:
        print(f"{f.severity.upper():8} {f.skill:12} {f.file}:{f.line}  {f.title}")
        if f.skill == "dependencies":
            print(f"{'':22} fix: {f.fix}  CVEs: {', '.join(f.evidence['cve'][:3])}"
                  f"{' ...' if len(f.evidence['cve']) > 3 else ''}")
    print(f"\n{len(findings)} findings")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m app.cli <folder>")
    main(sys.argv[1])
