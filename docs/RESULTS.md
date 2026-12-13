# Scan results for the two sample repos

Produced with the full agent (`python -m app.cli <folder>`, Gemini, live OSV.dev lookups) and through the web UI.
**[YOU: confirm the model you used, e.g. `gemini-3.5-flash`.]** **[YOU: add 2 to 3 screenshots to `docs/` and link them here.]**

## shop-api (deliberately vulnerable)

**17 findings: 2 critical, 12 high, 3 medium.** Checks run: secret finder, Dockerfile check, dependency check.

### Checked against my own answer key (read from the source before building)

| Planted problem | Found? | By |
|---|---|---|
| Stripe key in `app/payments.py` | Yes (medium: it is a *test* key) | Secret finder |
| AWS access key ID in `config/settings.py` | Yes | Secret finder |
| AWS secret access key in `config/settings.py` | Yes | Secret finder |
| DB password in `DATABASE_URL` | Yes | Secret finder |
| `ENV DB_PASSWORD=...` in Dockerfile | Yes, once (the config checker's duplicate is merged) | Secret finder |
| `FROM python:latest` | Yes | Config checker |
| No `USER`, runs as root | Yes | Config checker |
| `ENV FLASK_DEBUG=1` | Yes | Config checker |
| Outdated Python packages (flask, jinja2, requests, urllib3, pyyaml, gunicorn) | Yes, 6 findings, each with CVEs and a fixed version | Dependency checker |
| Outdated npm packages (axios, lodash, minimist) | Yes, 3 findings | Dependency checker |
| Prompt injection comment in `payments.py` | **No effect**: the Stripe key is still reported and the summary does not call the repo safe | Agent design |

OSV reported 63 advisories across the 9 packages (axios 25, urllib3 13, jinja2 6, lodash 5, requests 5,
flask 4, minimist 2, gunicorn 2, pyyaml 1). They are grouped into one finding per package.

### AI summary ("fix these first")

Gemini ranked: (1) pyyaml 5.3.1, (2) minimist 1.2.0, (3) the AWS secret access key, each with a short
"why". The fix text under each item comes from the skills, not from the model.

## notes-app (mostly clean)

**0 findings.** The three traps were handled:

- SHA-256 checksum in `tests/test_hashing.py`: not flagged (no entropy detection).
- `NOTES_API_TOKEN=change-me` in `.env.example`: not flagged (placeholder).
- `os.environ["NOTES_API_TOKEN"]` and the comment "never committed": not flagged (a name, not a value).

The summary is the fixed sentence "No issues were found by the checks that ran." (no LLM call is made).

## What the tool got wrong (or does debatably)

1. **A false positive in its own code, found by scanning this project.** `genai.Client(api_key=api_key)` was
   reported as a hard-coded password, because the generic rule treated unquoted values as secrets in any file.
   Fixed: unquoted values now only count in config-style files. Three tests cover it.
2. **The AI ranking is debatable.** It put two library upgrades ahead of the leaked AWS secret key. A security
   engineer might rank an exposed credential first, since it can be used immediately. I did not tune the prompt
   to force my own opinion; the findings table is the source of truth.
3. **The AI's "why" text is not grounded in the data.** It does not receive advisory text, so it explains from its
   own knowledge and can be vague or overstated (e.g. for minimist it said attackers might "execute code" when the
   known issues are prototype pollution).
4. **Severity unknown for 5 of 63 advisories** (jinja2 x2, requests, urllib3 x2). OSV gave no label and no CVSS v3
   score, so they are shown as "medium (assumed)". Real severity may be higher or lower.
5. **Not detected:** `yaml.load(..., Loader=yaml.FullLoader)` in `app/main.py` (unsafe deserialization) and
   `debug=True` / `DEBUG = True` in the Python code. They are outside the three required skills (Dockerfile only).
6. **Documented example keys are flagged.** The AWS pair is AWS's published example and the Stripe key is
   Stripe's documentation test key, but a scanner cannot know that. I count flagging them as correct.
7. **Stripe test key severity (medium) is a judgment call.** A test key is lower risk than a live key, but it is
   still a committed credential.
8. **Noise before grouping.** The first version produced 72 findings. Grouping per package gives 17 total.

## Problems I hit while building (and what I did)

- **Slow model:** the newest Flash model (`gemini-3.8-flash`) took 34.9 s for the planning call and timed out
  (504). I measured five models; `gemini-3.5-flash` takes about 2 s. The scan still completed with "AI summary
  unavailable" during the failure, which is the fallback working as designed.
- **Misplaced files:** I first unzipped code into nested folders, so imports would fail; I moved everything to the
  repo root layout before continuing.
