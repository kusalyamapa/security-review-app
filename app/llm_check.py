"""Check your Gemini key and find a model that works for this app.

  python -m app.llm_check                      test the model in GEMINI_MODEL
  python -m app.llm_check gemini-3.5-flash-lite gemini-3.1-flash-lite
                                               test several models (each is tried
                                               normally and with minimal thinking)

For each model it runs the REAL planning call (forced function calling) and prints
how long it took, so you can pick the fastest one that works. The key is never printed.
"""
import sys
import time

from .config import get_settings
from .llm import GeminiLLM, LLMError

SAMPLE_INVENTORY = {"total_files": 12, "dockerfiles": 1, "requirements_txt": 1,
                    "package_json": 1, "file_types": {"py": 8, "json": 1, "js": 1}}


def try_model(api_key: str, model: str, thinking: str | None) -> float | None:
    """Return the seconds the call took, or None if it failed."""
    label = f"{model} (thinking={thinking or 'default'})"
    llm = GeminiLLM(api_key, model, thinking_level=thinking, timeout_ms=40_000)
    start = time.time()
    try:
        skills = llm.choose_skills(SAMPLE_INVENTORY)
        took = time.time() - start
        print(f"  OK     {took:5.1f}s  {label} -> {skills}", flush=True)
        return took
    except LLMError as exc:
        print(f"  FAILED {time.time() - start:5.1f}s  {label}: {str(exc)[:140]}", flush=True)
        return None


def main(models: list[str]) -> None:
    settings = get_settings()
    if not settings.gemini_api_key:
        raise SystemExit("GEMINI_API_KEY is not set. Put it in your .env file.")
    models = models or [settings.gemini_model]
    print("Testing the real planning call (forced function calling):", flush=True)
    working = []
    for model in models:
        for thinking in (settings.gemini_thinking_level or None, "minimal"):
            took = try_model(settings.gemini_api_key, model, thinking)
            if took is not None:
                working.append((took, model, thinking))
            if thinking == "minimal":
                break
    print()
    if working:
        _, model, thinking = min(working, key=lambda w: w[0])
        print("Fastest working combination. Put this in your .env:")
        print(f"  GEMINI_MODEL={model}")
        print(f"  GEMINI_THINKING_LEVEL={thinking or ''}")
    else:
        print("Nothing worked. Try other model names from the earlier list, or run again later.")


if __name__ == "__main__":
    main(sys.argv[1:])
