"""Upload validation and safe unzipping.

Threats handled here:
  * zip slip: an entry named "../../x" or "/etc/x" that would be written
    OUTSIDE the scan folder. Every target path is resolved and checked.
  * zip bombs: a tiny zip that expands to gigabytes. We limit file count and
    total unpacked size, and count the bytes we really write (the sizes
    declared inside a zip can lie).
  * symlinks inside the zip, and non-zip files named ".zip".
"""
from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

CHUNK = 1024 * 1024


class UploadError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def check_filename(filename: str | None) -> None:
    if not filename or not filename.lower().endswith(".zip"):
        raise UploadError("Only .zip files are accepted.")


def save_limited(stream, dest: Path, max_bytes: int) -> None:
    """Copy an upload to disk, stopping as soon as it exceeds the size limit."""
    total = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(dest, "wb") as out:
            while chunk := stream.read(CHUNK):
                total += len(chunk)
                if total > max_bytes:
                    raise UploadError(f"File too large (limit {max_bytes // (1024 * 1024)} MB).", 413)
                out.write(chunk)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def extract_zip(zip_path: Path, dest: Path, max_files: int, max_bytes: int) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    try:
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            if not infos:
                raise UploadError("The zip file is empty.")
            if len(infos) > max_files:
                raise UploadError(f"Zip has too many files (limit {max_files}).")
            if sum(i.file_size for i in infos) > max_bytes:
                raise UploadError("Zip is too large once unpacked.", 413)
            written = 0
            for info in infos:
                if "__MACOSX" in Path(info.filename).parts:
                    continue
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise UploadError("Zip contains a symbolic link, which is not allowed.")
                target = (dest / info.filename).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise UploadError("Zip contains a path outside the scan folder (zip slip). Rejected.")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    while chunk := src.read(CHUNK):
                        written += len(chunk)
                        if written > max_bytes:
                            raise UploadError("Zip is too large once unpacked.", 413)
                        out.write(chunk)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise UploadError("This is not a valid (or is an encrypted) zip file.") from exc
    except UploadError:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def find_scan_root(dest: Path, zip_name: str) -> tuple[Path, str]:
    """If the zip holds one top-level folder (the usual case), scan inside it."""
    entries = [p for p in dest.iterdir() if p.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0], entries[0].name
    return dest, Path(zip_name).stem
