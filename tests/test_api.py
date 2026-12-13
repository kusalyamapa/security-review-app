"""API tests: upload validation, background scan flow, findings, failure handling."""
import os

from tests.conftest import make_zip, upload, wait_done

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
SHOP = {
    "shop/config/settings.py": f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\nDEBUG = True\n',
    "shop/Dockerfile": "FROM python:latest\nENV DB_PASSWORD=shop_db_pass_2019\n",
}


def test_upload_runs_in_background_and_stores_findings(client):
    resp = upload(client, make_zip(SHOP))
    assert resp.status_code == 202
    scan = resp.json()
    assert scan["status"] in ("queued", "running", "done")  # returns before the scan finishes
    assert scan["repo_name"] == "shop"
    done = wait_done(client, scan["id"])
    assert done["status"] == "done"
    assert done["skills_run"] == ["secrets", "config", "dependencies"]
    assert done["counts"]["high"] >= 2 and done["total_findings"] == sum(done["counts"].values())

    findings = client.get(f"/api/scans/{scan['id']}/findings").json()
    rules = {f["rule_id"] for f in findings}
    assert {"aws-access-key", "hardcoded-password", "latest-tag", "runs-as-root"} <= rules
    aws = next(f for f in findings if f["rule_id"] == "aws-access-key")
    assert (aws["file"], aws["line"]) == ("config/settings.py", 1)  # top-level folder stripped
    assert AWS_KEY not in client.get(f"/api/scans/{scan['id']}/findings").text  # masked


def test_duplicate_env_secret_is_merged(client):
    scan = upload(client, make_zip(SHOP)).json()
    wait_done(client, scan["id"])
    findings = client.get(f"/api/scans/{scan['id']}/findings").json()
    on_dockerfile_line2 = [f for f in findings if f["file"] == "Dockerfile" and f["line"] == 2]
    assert [f["skill"] for f in on_dockerfile_line2] == ["secrets"]


def test_findings_sorted_by_severity_and_filterable(client):
    scan = upload(client, make_zip(SHOP)).json()
    wait_done(client, scan["id"])
    findings = client.get(f"/api/scans/{scan['id']}/findings").json()
    ranks = [{"critical": 0, "high": 1, "medium": 2, "low": 3}[f["severity"]] for f in findings]
    assert ranks == sorted(ranks)
    medium = client.get(f"/api/scans/{scan['id']}/findings", params={"severity": "medium"}).json()
    assert medium and all(f["severity"] == "medium" for f in medium)
    assert client.get(f"/api/scans/{scan['id']}/findings", params={"severity": "bogus"}).status_code == 422


def test_scan_list_has_counts_newest_first(client):
    first = upload(client, make_zip(SHOP), "a.zip").json()
    second = upload(client, make_zip({"x/readme.md": "hi"}), "b.zip").json()
    wait_done(client, first["id"]); wait_done(client, second["id"])
    scans = client.get("/api/scans").json()
    assert [s["id"] for s in scans] == [second["id"], first["id"]]
    assert scans[1]["counts"]["high"] >= 2 and scans[0]["total_findings"] == 0


def test_unknown_scan_is_404(client):
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/api/scans/nope/findings").status_code == 404


def test_rejects_non_zip_filename(client):
    assert upload(client, b"hello", "notes.txt").status_code == 400


def test_rejects_fake_zip_content(client):
    resp = upload(client, b"this is not a zip", "evil.zip")
    assert resp.status_code == 400 and "valid" in resp.json()["detail"]


def test_rejects_oversized_upload(client):
    big = make_zip({"a.bin": "x" * (2 * 1024 * 1024)})  # limit is 1 MB in tests
    big = big + b"\0" * (2 * 1024 * 1024)               # make sure the .zip itself is > 1 MB
    assert upload(client, big).status_code == 413


def test_zip_slip_is_rejected_and_nothing_is_written_outside(client, tmp_path):
    evil = make_zip({"../../evil.txt": "pwned", "ok/readme.md": "hi"})
    resp = upload(client, evil)
    assert resp.status_code == 400 and "zip slip" in resp.json()["detail"]
    assert not list(tmp_path.rglob("evil.txt"))


def test_absolute_path_entry_is_rejected(client, tmp_path):
    resp = upload(client, make_zip({"/tmp/abs_evil.txt": "x"}))
    assert resp.status_code == 400
    assert not os.path.exists("/tmp/abs_evil.txt")


def test_zip_bomb_by_declared_size_is_rejected(client, monkeypatch):
    monkeypatch.setenv("MAX_UNPACKED_MB", "1")
    bomb = make_zip({"zeros.txt": "0" * (3 * 1024 * 1024)})  # compresses to a few KB
    assert upload(client, bomb).status_code == 413


def test_rejected_uploads_leave_no_files_behind(client, tmp_path):
    upload(client, make_zip({"../x.txt": "1"}))
    assert not any((tmp_path / "data" / "scans").glob("*/*"))


def test_one_failing_skill_does_not_fail_the_scan(client, monkeypatch):
    from app import pipeline
    from app.skills.dependencies import DependencyLookupError

    def boom(root):
        raise DependencyLookupError("OSV.dev lookup failed: offline")

    monkeypatch.setitem(pipeline.SKILLS, "dependencies", boom)
    scan = upload(client, make_zip(SHOP)).json()
    done = wait_done(client, scan["id"])
    assert done["status"] == "done"
    assert "dependencies" in done["skill_errors"] and "dependencies" not in done["skills_run"]
    assert done["total_findings"] > 0


def test_scan_fails_cleanly_when_every_skill_fails(client, monkeypatch):
    from app import pipeline

    def boom(root):
        raise ValueError("broken")

    for name in list(pipeline.SKILLS):
        monkeypatch.setitem(pipeline.SKILLS, name, boom)
    scan = upload(client, make_zip(SHOP)).json()
    done = wait_done(client, scan["id"])
    assert done["status"] == "failed" and "Every check failed" in done["error"]


def test_unpacked_files_are_deleted_after_the_scan(client, tmp_path):
    scan = upload(client, make_zip(SHOP)).json()
    wait_done(client, scan["id"])
    import time; time.sleep(0.2)
    assert not (tmp_path / "data" / "scans" / scan["id"]).exists()


def test_interrupted_scans_are_marked_failed_on_restart(client):
    from app import db
    scan_id = db.create_scan("ghost")  # stays 'queued' forever, like after a crash
    assert db.recover_interrupted_scans() == 1
    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "failed" and "restarted" in scan["error"]
