"""Unit tests for the dependency checker. OSV.dev is replaced by fakes: no network."""
import json

import pytest
import requests

from app.skills.dependencies import (
    Dependency, DependencyLookupError, OsvClient, check_dependencies, cvss3_score,
    parse_package_json, parse_requirements, score_to_severity, vuln_severity)


# ---------------------------------------------------------------- fakes
class FakeOsv:
    """Stands in for OsvClient. `table` maps (name, version) -> list of vuln records."""

    def __init__(self, table):
        self.table, self.records = table, {}

    def query_ids(self, deps):
        out = []
        for d in deps:
            vulns = self.table.get((d.name, d.version), [])
            self.records.update({v["id"]: v for v in vulns})
            out.append({v["id"] for v in vulns})
        return out

    def get_vuln(self, vuln_id):
        return self.records[vuln_id]


def vuln(vid, aliases=(), severity="HIGH", fixed=("2.0.0",), name="flask", eco="PyPI", summary="bad"):
    return {"id": vid, "aliases": list(aliases), "summary": summary,
            "database_specific": {"severity": severity},
            "affected": [{"package": {"name": name, "ecosystem": eco},
                          "ranges": [{"type": "ECOSYSTEM",
                                      "events": [{"introduced": "0"}] +
                                                [{"fixed": f} for f in fixed]}]}]}


def write(tmp_path, name, content):
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(content)


# -------------------------------------------------------------- parsing
def test_parse_requirements_pinned_only():
    text = ("# comment\nflask==0.12.2\nrequests[security]==2.19.1  # inline\n"
            "numpy>=1.0\nscipy\n-r other.txt\nPyYAML==5.3.1 ; python_version>'3'\n")
    deps = parse_requirements("requirements.txt", text)
    assert [(d.name, d.version, d.line) for d in deps] == [
        ("flask", "0.12.2", 2), ("requests", "2.19.1", 3), ("PyYAML", "5.3.1", 7)]


def test_parse_package_json_exact_and_caret_but_not_ranges():
    text = json.dumps({"dependencies": {"axios": "0.21.0", "lodash": "^4.17.15",
                                        "a": ">=1.0.0", "b": "latest", "c": "git+https://x"},
                       "devDependencies": {"jest": "~29.0.0"}}, indent=2)
    deps = parse_package_json("package.json", text)
    assert [(d.name, d.version, d.ecosystem) for d in deps] == [
        ("axios", "0.21.0", "npm"), ("lodash", "4.17.15", "npm"), ("jest", "29.0.0", "npm")]
    assert all(d.line for d in deps)


def test_broken_package_json_is_ignored():
    assert parse_package_json("package.json", "{not json") == []


# ------------------------------------------------------------- severity
def test_cvss3_known_vectors():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_score("garbage") is None


def test_severity_labels_and_fallbacks():
    assert vuln_severity({"database_specific": {"severity": "MODERATE"}}) == ("medium", "advisory label")
    v = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    assert vuln_severity(v) == ("critical", "CVSS v3 score")
    assert vuln_severity({})[0] == "medium"
    assert score_to_severity(3.9) == "low" and score_to_severity(7.0) == "high"


# ------------------------------------------------------------- findings
def test_finding_has_cve_severity_and_fixed_version(tmp_path):
    write(tmp_path, "requirements.txt", "flask==0.12.2\n")
    osv = FakeOsv({("flask", "0.12.2"): [vuln("GHSA-1", ["CVE-2018-1000656"], "HIGH", ("0.12.3",))]})
    [f] = check_dependencies(tmp_path, osv)
    assert (f.skill, f.severity, f.file, f.line) == ("dependencies", "high", "requirements.txt", 1)
    assert f.evidence["cve"] == ["CVE-2018-1000656"]
    assert f.evidence["fixed_version"] == "0.12.3"
    assert "0.12.3" in f.fix and f.evidence["package"] == "flask"


def test_records_for_same_cve_are_merged_and_highest_severity_wins(tmp_path):
    write(tmp_path, "requirements.txt", "flask==0.12.2\n")
    osv = FakeOsv({("flask", "0.12.2"): [
        vuln("GHSA-1", ["CVE-2020-1"], "MODERATE"), vuln("PYSEC-9", ["CVE-2020-1"], "CRITICAL"),
        vuln("GHSA-2", ["CVE-2021-2"], "LOW")]})
    [f] = check_dependencies(tmp_path, osv)  # ONE finding per package
    assert f.severity == "critical"
    assert f.evidence["vulnerability_count"] == 2  # the two CVE-2020-1 records became one
    assert f.evidence["cve"] == ["CVE-2020-1", "CVE-2021-2"]
    assert [v["severity"] for v in f.evidence["vulnerabilities"]] == ["critical", "low"]


def test_many_vulnerabilities_give_one_finding_and_the_highest_needed_fix(tmp_path):
    write(tmp_path, "requirements.txt", "flask==0.12.2\nrequests==2.19.1\n")
    osv = FakeOsv({("flask", "0.12.2"): [
        vuln("A", ["CVE-1"], "HIGH", ("0.12.3",)), vuln("B", ["CVE-2"], "LOW", ("2.2.5",)),
        vuln("C", ["CVE-3"], "MEDIUM", ())]})
    [f] = check_dependencies(tmp_path, osv)
    assert f.evidence["fixed_version"] == "2.2.5"  # upgrading to this fixes everything fixable
    assert f.evidence["vulnerability_count"] == 3
    assert "1 issue(s) have no fixed version" in f.fix
    assert "3 known vulnerabilities" in f.title


def test_fixed_version_is_lowest_above_installed(tmp_path):
    write(tmp_path, "requirements.txt", "flask==1.5.0\n")
    osv = FakeOsv({("flask", "1.5.0"): [vuln("GHSA-1", [], "HIGH", ("1.0.1", "1.5.3", "2.0.0"))]})
    assert check_dependencies(tmp_path, osv)[0].evidence["fixed_version"] == "1.5.3"


def test_no_fixed_version_gives_honest_fix_text(tmp_path):
    write(tmp_path, "requirements.txt", "flask==1.0.0\n")
    osv = FakeOsv({("flask", "1.0.0"): [vuln("GHSA-1", [], "HIGH", ())]})
    f = check_dependencies(tmp_path, osv)[0]
    assert f.evidence["fixed_version"] is None and "No fixed version" in f.fix


def test_clean_repo_and_repo_without_manifests(tmp_path):
    write(tmp_path, "requirements.txt", "fastapi==0.166.0\n")
    assert check_dependencies(tmp_path, FakeOsv({})) == []
    empty = tmp_path / "empty"
    empty.mkdir()
    assert check_dependencies(empty, FakeOsv({})) == []


def test_npm_finding(tmp_path):
    write(tmp_path, "frontend/package.json", '{\n "dependencies": {\n  "lodash": "4.17.15"\n }\n}\n')
    osv = FakeOsv({("lodash", "4.17.15"): [vuln("GHSA-3", ["CVE-2020-8203"], "HIGH", ("4.17.19",), "lodash", "npm")]})
    [f] = check_dependencies(tmp_path, osv)
    assert (f.file, f.line, f.evidence["ecosystem"]) == ("frontend/package.json", 3, "npm")


# --------------------------------------------------------- OSV client
class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload, self.status = payload, status

    def raise_for_status(self):
        if self.status >= 400:
            raise requests.HTTPError(str(self.status))

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []

    def post(self, url, **kw):
        self.calls.append(("post", kw.get("json")))
        return self.responses.pop(0)

    def get(self, url, **kw):
        self.calls.append(("get", url))
        return self.responses.pop(0)


def test_client_follows_pagination():
    deps = [Dependency("flask", "0.12.2", "PyPI", "r.txt", 1)]
    session = FakeSession([
        FakeResponse({"results": [{"vulns": [{"id": "A"}], "next_page_token": "t1"}]}),
        FakeResponse({"results": [{"vulns": [{"id": "B"}]}]})])
    assert OsvClient(session).query_ids(deps) == [{"A", "B"}]
    assert session.calls[1][1]["queries"][0]["page_token"] == "t1"


def test_client_raises_when_osv_unreachable(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    deps = [Dependency("flask", "0.12.2", "PyPI", "r.txt", 1)]
    session = FakeSession([FakeResponse({}, 500)] * 3)
    with pytest.raises(DependencyLookupError):
        OsvClient(session).query_ids(deps)


def test_unreachable_osv_is_an_error_not_an_empty_result(tmp_path, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    write(tmp_path, "requirements.txt", "flask==0.12.2\n")
    with pytest.raises(DependencyLookupError):
        check_dependencies(tmp_path, OsvClient(FakeSession([FakeResponse({}, 503)] * 3)))
