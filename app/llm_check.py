"""Check your Gemini key and model.   Usage:  python -m app.llm_check

Prints which Flash models your key can use, then makes one tiny test call with
the model set in GEMINI_MODEL. Your key itself is never printed.
"""
from .config import get_settings


def main() -> None:
    settings = get_settings()
    if not settings.gemini_api_key:
        raise SystemExit("GEMINI_API_KEY is not set. Put it in your .env file.")
    from google import genai
    client = genai.Client(api_key=settings.gemini_api_key)
    print("Models your key can see (names containing 'flash'):")
    try:
        names = sorted(m.name.replace("models/", "") for m in client.models.list()
                       if "flash" in m.name and "generateContent" in (m.supported_actions or ["generateContent"]))
        for n in names:
            print("  ", n)
    except Exception as exc:  # noqa: BLE001
        print("   could not list models:", type(exc).__name__, str(exc)[:200])
    print(f"\nTesting GEMINI_MODEL={settings.gemini_model} ...")
    try:
        r = client.models.generate_content(model=settings.gemini_model, contents="Reply with the single word: OK")
        print("SUCCESS. Model answered:", (r.text or "").strip()[:40])
    except Exception as exc:  # noqa: BLE001
        print("FAILED:", type(exc).__name__, str(exc)[:300])
        print("Fix: set GEMINI_MODEL in .env to one of the names listed above, then run this again.")


if __name__ == "__main__":
    main()
