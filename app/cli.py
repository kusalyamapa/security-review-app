"""Run the full agent (LLM planning + skills + summary) on a folder and print the result.

Usage:  python -m app.cli path/to/repo
No server and no database needed. Handy for trying a repo and for the README results.
"""
import sys
from pathlib import Path

from app.agent import analyse


def main(path: str) -> None:
    if not Path(path).is_dir():
        sys.exit(f"Not a folder: {path}")
    result = analyse(Path(path), on_step=lambda text: print(f"  ... {text}"))
    print()
    for name, err in result.skill_errors.items():
        label = "AI unavailable" if name == "llm" else f"{name} check failed"
        print(f"!! {label}: {err}")
    print(f"Skills run: {', '.join(result.skills_run)}\n")
    for f in result.findings:
        print(f"{f.severity.upper():8} {f.skill:12} {f.file}:{f.line}  {f.title}")
        if f.skill == "dependencies":
            cves = f.evidence["cve"]
            print(f"{'':22} fix: {f.fix}  CVEs: {', '.join(cves[:3])}{' ...' if len(cves) > 3 else ''}")
    print(f"\n{len(result.findings)} findings")
    print("\n=== AI summary: top things to fix first ===")
    print(result.summary if result.summary else "(unavailable)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m app.cli <folder>")
    main(sys.argv[1])
