"""REST API. Run with:  uvicorn app.main:app --reload"""
from __future__ import annotations

import shutil
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, UploadFile
from fastapi.staticfiles import StaticFiles

from . import db, uploads, worker
from .config import get_settings
from .skills.base import SEVERITY_ORDER


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    db.recover_interrupted_scans()
    yield


app = FastAPI(title="AI security review", lifespan=lifespan)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/scans", status_code=202)
def create_scan(file: UploadFile):
    """Validate and unpack the zip now (so errors are immediate), scan in the background."""
    settings = get_settings()
    scan_id = uuid.uuid4().hex
    scan_dir = settings.data_dir / "scans" / scan_id
    try:
        uploads.check_filename(file.filename)
        zip_path = scan_dir / "upload.zip"
        uploads.save_limited(file.file, zip_path, settings.max_upload_bytes)
        repo_dir = scan_dir / "repo"
        uploads.extract_zip(zip_path, repo_dir, settings.max_files, settings.max_unpacked_bytes)
        zip_path.unlink(missing_ok=True)
        root, repo_name = uploads.find_scan_root(repo_dir, file.filename)
    except uploads.UploadError as exc:
        shutil.rmtree(scan_dir, ignore_errors=True)  # never leave rejected uploads behind
        raise HTTPException(status_code=exc.status, detail=exc.message)
    db.create_scan(repo_name, scan_id)
    worker.submit(scan_id, root, scan_dir)
    return db.get_scan(scan_id)


@app.get("/api/scans")
def list_scans():
    return db.list_scans()


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: str, severity: str | None = Query(default=None)):
    if severity is not None and severity not in SEVERITY_ORDER:
        raise HTTPException(status_code=422, detail=f"severity must be one of {list(SEVERITY_ORDER)}")
    if not db.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return db.list_findings(scan_id, severity)


STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.is_dir():  # the UI (added in a later step)
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
