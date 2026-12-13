"""Background scan runner: scans never run inside the HTTP request."""
from __future__ import annotations

import logging
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import agent, db

log = logging.getLogger("scanner")
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")


def submit(scan_id: str, root: Path, scan_dir: Path) -> None:
    _executor.submit(run_scan, scan_id, root, scan_dir)


def run_scan(scan_id: str, root: Path, scan_dir: Path) -> None:
    try:
        db.set_running(scan_id)
        result = agent.analyse(root, on_step=lambda text: db.set_progress(scan_id, text))
        db.save_result(scan_id, result.findings, result.skills_run, result.skill_errors,
                       result.summary, result.summary_status)
    except Exception as exc:  # noqa: BLE001 - any crash must end as status=failed
        log.exception("scan %s failed", scan_id)
        db.set_failed(scan_id, f"{type(exc).__name__}: {exc}")
    finally:
        shutil.rmtree(scan_dir, ignore_errors=True)  # do not keep untrusted code on disk
