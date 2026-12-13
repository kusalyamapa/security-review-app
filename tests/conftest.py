"""Shared test setup: every test gets its own empty data folder and no real API key."""
import io
import time
import zipfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    from app.main import app
    with TestClient(app) as c:
        yield c


def make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def upload(client, data: bytes, filename="repo.zip"):
    return client.post("/api/scans", files={"file": (filename, data, "application/zip")})


def wait_done(client, scan_id, timeout=10):
    """Poll like the UI does until the scan leaves queued/running."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in ("done", "failed"):
            return scan
        time.sleep(0.05)
    raise AssertionError("scan did not finish in time")
