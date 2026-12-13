"""Settings, read from environment variables (and a local .env file).

Real keys live only in the environment / .env, never in the repository.
Settings are read on every call so tests can change them easily.
"""
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    max_upload_bytes: int      # size of the uploaded .zip
    max_unpacked_bytes: int    # total size after unzipping (zip-bomb guard)
    max_files: int             # number of files inside the zip (zip-bomb guard)
    gemini_api_key: str
    gemini_model: str
    gemini_thinking_level: str  # optional: minimal | low | medium | high ('' = model default)


def get_settings() -> Settings:
    mb = 1024 * 1024
    return Settings(
        data_dir=Path(os.getenv("DATA_DIR", "data")),
        max_upload_bytes=int(float(os.getenv("MAX_UPLOAD_MB", "20")) * mb),
        max_unpacked_bytes=int(float(os.getenv("MAX_UNPACKED_MB", "100")) * mb),
        max_files=int(os.getenv("MAX_FILES", "5000")),
        gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash"),
        gemini_thinking_level=os.getenv("GEMINI_THINKING_LEVEL", "").strip().lower(),
    )
