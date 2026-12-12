"""Dependency checker skill: known vulnerabilities in pinned dependencies.

Reads requirements.txt (PyPI) and package.json (npm), asks the public
OSV.dev API about each exact version, and returns one finding per
vulnerability with severity and the fixed version.

Limits (also listed in the README): only exactly pinned versions are checked
(`pkg==1.2.3`); npm ranges like ^1.2.3 are checked at their base version;
lock files, pyproject.toml and transitive dependencies are not read.

If OSV cannot be reached we RAISE instead of returning an empty list, because
"no findings" would wrongly look like "this repo is clean".
"""
from __future__ import annotations

import json
import math
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import requests
from packaging.version import InvalidVersion, Version

from .base import Finding, SEVERITY_ORDER, iter_text_files

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 100
TIMEOUT = 15


class DependencyLookupError(Exception):
    """OSV.dev could not be reached or returned something unusable."""


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str  # "PyPI" or "npm"
    file: str
    line: int | None


# ----------------------------------------------------------------- parsing
REQ_LINE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")
NPM_VERSION = re.compile(r"^[\^~=v]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)$")


def parse_requirements(rel_path: str, text: str) -> list[Dependency]:
    deps = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-")):  # comments, -r other.txt, --hash, etc.
            continue
        m = REQ_LINE.match(line)
        if m:
            deps.append(Dependency(m.group(1), m.group(2), "PyPI", rel_path, lineno))
    return deps


def parse_package_json(rel_path: str, text: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lines = text.splitlines()
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        table = data.get(section)
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            m = NPM_VERSION.match(spec.strip()) if isinstance(spec, str) else None
            if not m:  # ranges, git urls, "latest", workspace: ... cannot be looked up exactly
                continue
            line = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), None)
            deps.append(Dependency(name, m.group(1), "npm", rel_path, line))
    return deps


def collect_dependencies(root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    for rel, text in iter_text_files(Path(root)):
        if rel.name == "requirements.txt":
            deps.extend(parse_requirements(rel.as_posix(), text))
        elif rel.name == "package.json":
            deps.extend(parse_package_json(rel.as_posix(), text))
    return deps


# ------------------------------------------------------------- OSV client
class OsvClient:
    """Thin wrapper around the two OSV endpoints we need."""

    def __init__(self, session=None):
        self.session = session or requests.Session()
        self._cache: dict[str, dict] = {}

    def _request(self, method: str, url: str, **kwargs):
        last = None
        for attempt in range(3):
            try:
                resp = getattr(self.session, method)(url, timeout=TIMEOUT, **kwargs)
                resp.raise_for_status()
                return resp.json()
            except (requests.RequestException, ValueError) as exc:
                last = exc
                time.sleep(0.5 * (attempt + 1))
        raise DependencyLookupError(f"OSV.dev lookup failed: {last}")

    def query_ids(self, deps: list[Dependency]) -> list[set[str]]:
        """For each dependency, the set of vulnerability IDs OSV knows about."""
        ids: list[set[str]] = [set() for _ in deps]
        pending = [(i, {"package": {"name": d.name, "ecosystem": d.ecosystem},
                        "version": d.version}) for i, d in enumerate(deps)]
        for _ in range(20):  # follow pagination, with a safety cap
            if not pending:
                break
            following = []
            for start in range(0, len(pending), BATCH_SIZE):
                chunk = pending[start:start + BATCH_SIZE]
                data = self._request("post", OSV_BATCH_URL,
                                     json={"queries": [q for _, q in chunk]})
                results = data.get("results", [])
                if len(results) != len(chunk):
                    raise DependencyLookupError("OSV returned an unexpected response size")
                for (i, query), res in zip(chunk, results):
                    ids[i].update(v["id"] for v in res.get("vulns", []) if "id" in v)
                    if res.get("next_page_token"):
                        following.append((i, {**query, "page_token": res["next_page_token"]}))
            pending = following
        return ids

    def get_vuln(self, vuln_id: str) -> dict:
        if vuln_id not in self._cache:
            self._cache[vuln_id] = self._request("get", OSV_VULN_URL.format(id=vuln_id))
        return self._cache[vuln_id]


# --------------------------------------------------------------- severity
CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS v3.x vector string, or None if it cannot be parsed."""
    try:
        parts = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = parts["S"] == "C"
        pr_table = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
                    "H": 0.5 if scope_changed else 0.27}
        c, i, a = (CVSS3_WEIGHTS["CIA"][parts[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed
                  else 6.42 * iss)
        exploit = (8.22 * CVSS3_WEIGHTS["AV"][parts["AV"]] * CVSS3_WEIGHTS["AC"][parts["AC"]]
                   * pr_table[parts["PR"]] * CVSS3_WEIGHTS["UI"][parts["UI"]])
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if scope_changed else impact + exploit
    return math.ceil(min(total, 10) * 10) / 10


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


LABELS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
          "MEDIUM": "medium", "LOW": "low"}


def vuln_severity(vuln: dict) -> tuple[str, str]:
    """Return (severity, where it came from)."""
    label = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    if label in LABELS:
        return LABELS[label], "advisory label"
    for entry in vuln.get("severity") or []:
        if str(entry.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(entry.get("score", "")))
            if score is not None:
                return score_to_severity(score), "CVSS v3 score"
    return "medium", "unknown (defaulted to medium)"


# ------------------------------------------------------- fixed versions
def _norm(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def _parse(v: str):
    try:
        return Version(v)
    except InvalidVersion:
        return None


def fixed_version(vulns: list[dict], dep: Dependency) -> str | None:
    """Lowest fixed version above the installed one, across all merged records."""
    current = _parse(dep.version)
    candidates = []
    for vuln in vulns:
        for aff in vuln.get("affected") or []:
            pkg = aff.get("package") or {}
            if pkg.get("ecosystem") != dep.ecosystem or \
                    _norm(pkg.get("name", ""), dep.ecosystem) != _norm(dep.name, dep.ecosystem):
                continue
            for rng in aff.get("ranges") or []:
                for event in rng.get("events") or []:
                    parsed = _parse(str(event.get("fixed", "")))
                    if parsed is not None and current is not None and parsed > current:
                        candidates.append(parsed)
    return str(min(candidates)) if candidates else None


# ---------------------------------------------------------------- findings
def merge_aliases(vulns: list[dict]) -> list[list[dict]]:
    """Group records that describe the same issue (they share an id or alias)."""
    groups: list[tuple[set[str], list[dict]]] = []
    for vuln in vulns:
        names = {vuln["id"], *(vuln.get("aliases") or [])}
        merged_names, merged = set(names), [vuln]
        remaining = []
        for gnames, gvulns in groups:
            if gnames & names:
                merged_names |= gnames
                merged += gvulns
            else:
                remaining.append((gnames, gvulns))
        groups = remaining + [(merged_names, merged)]
    return [g[1] for g in groups]


def build_findings(dep: Dependency, vulns: list[dict]) -> list[Finding]:
    """ONE finding per vulnerable package; every CVE is listed in its evidence.

    (First version produced one finding per CVE. axios alone gave 22 rows on
    the sample repo, which is unreadable, so we group per package.)
    """
    entries = []
    for group in merge_aliases(vulns):
        all_ids = sorted({v["id"] for v in group} | {a for v in group for a in v.get("aliases") or []})
        cves = [i for i in all_ids if i.startswith("CVE-")]
        severity, source = min((vuln_severity(v) for v in group), key=lambda r: SEVERITY_ORDER[r[0]])
        entries.append({
            "vuln_id": group[0]["id"], "cve": cves, "severity": severity,
            "severity_source": source, "fixed_version": fixed_version(group, dep),
            "summary": next((v["summary"] for v in group if v.get("summary")), "")[:200],
            "reference": f"https://osv.dev/vulnerability/{group[0]['id']}"})
    if not entries:
        return []
    entries.sort(key=lambda e: (SEVERITY_ORDER[e["severity"]], e["vuln_id"]))
    worst = entries[0]["severity"]
    fixes = [(_parse(e["fixed_version"]), e["fixed_version"]) for e in entries if e["fixed_version"]]
    recommended = max(fixes, key=lambda f: f[0])[1] if fixes else None
    unfixed = sum(1 for e in entries if not e["fixed_version"])
    all_cves = sorted({c for e in entries for c in e["cve"]})
    label = entries[0]["cve"][0] if len(entries) == 1 and entries[0]["cve"] else None
    title = (f"{dep.name} {dep.version} has a known vulnerability ({label or entries[0]['vuln_id']})"
             if len(entries) == 1 else
             f"{dep.name} {dep.version} has {len(entries)} known vulnerabilities (worst: {worst})")
    if recommended:
        fix = f"Upgrade {dep.name} to {recommended} or later."
        if unfixed:
            fix += f" {unfixed} issue(s) have no fixed version listed."
    else:
        fix = "No fixed version is listed. Check the advisories, or replace the package."
    return [Finding(
        skill="dependencies", rule_id="vulnerable-dependency", severity=worst, title=title,
        file=dep.file, line=dep.line,
        evidence={"package": dep.name, "installed_version": dep.version,
                  "ecosystem": dep.ecosystem, "vulnerability_count": len(entries),
                  "cve": all_cves, "fixed_version": recommended,
                  "unknown_severity_count": sum(1 for e in entries if e["severity_source"].startswith("unknown")),
                  "vulnerabilities": entries},
        fix=fix)]


def check_dependencies(root: str | Path, osv: OsvClient | None = None) -> list[Finding]:
    """Skill entry point. `osv` can be replaced by a fake in tests."""
    deps = collect_dependencies(Path(root))
    if not deps:
        return []
    osv = osv or OsvClient()
    id_sets = osv.query_ids(deps)
    needed = sorted(set().union(*id_sets))
    with ThreadPoolExecutor(max_workers=8) as pool:
        records = dict(zip(needed, pool.map(osv.get_vuln, needed)))
    findings: list[Finding] = []
    for dep, ids in zip(deps, id_sets):
        vulns = [records[i] for i in sorted(ids)]
        findings.extend(build_findings(dep, vulns))
    return findings
