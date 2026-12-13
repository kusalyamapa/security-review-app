"""Guards for the web UI (static files served by the API)."""
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "static"


def test_ui_pages_are_served(client):
    index = client.get("/")
    assert index.status_code == 200 and "Security Review" in index.text
    assert client.get("/app.js").status_code == 200
    assert client.get("/style.css").status_code == 200


def test_api_still_wins_over_static_files(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_ui_never_inserts_repo_text_as_html():
    """File paths, code lines and package names come from untrusted repos.
    The UI must only use textContent-style insertion, never HTML strings."""
    js = (STATIC / "app.js").read_text()
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert banned not in js, f"{banned} found in app.js: XSS risk"


def test_ui_only_links_to_osv_domain():
    js = (STATIC / "app.js").read_text()
    assert 'startsWith("https://osv.dev/")' in js
