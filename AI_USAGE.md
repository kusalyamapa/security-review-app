# AI usage


## Tools used

**1. Claude (Anthropic), as a chat and coding assistant while building this project.**
Used for:
- Planning the order of work and the architecture.
- Drafting the code for the three skills, the REST API, the SQLite layer, the safe unzip, the agent
  and the Gemini wrapper, the web UI (HTML/CSS/JS), the Dockerfile, docker-compose file and CI workflow.
- Drafting the unit and API tests, and drafts of DESIGN.md, README.md and docs/RESULTS.md.
- Suggesting fixes when I pasted back errors and outputs.

Most of the code in this repository was **first drafted by Claude**. I want to be clear about that.

**2. Google Gemini API, as a runtime component of the product** (not a development tool). It chooses which
skills to run and ranks the top 3 findings. It cannot create findings.

## What I did myself


- Created the repository, set up Python, Git and Docker on my machine, and committed in small steps.
- Ran every piece of code and the tests locally, and pasted back what I saw.
- Ran the live checks the assistant could not run: the OSV.dev lookup on both sample repos, my Gemini key and
  model test (this showed `gemini-3.8-flash` taking 35 s and timing out), and the full scan in the web UI.
- Noticed and fixed my own mistakes, such as files unzipped into the wrong folder.
- Read the code and can explain it
- Drew the paper sketches, wrote my own parts of DESIGN.md, and recorded the demo video.
- Chose to keep the AI's top-3 ranking as shown, and documented where I think it is debatable.

## How I checked AI-written work

- Unit tests for each skill, run without any LLM or network.
- Mutation checks: I (with the assistant) deliberately removed a safety rule (zip-slip guard, "secret finder
  always runs", the "model obeyed the injection" check, no-snippets-to-the-model) and confirmed a test failed.
- Scanned both sample repos and compared against an answer key I wrote from reading the source first.
- Scanned this project's own code with its own scanner, which found a real false positive that I then fixed.
- Looked at real screenshots of the UI in a browser, which caught a rendering bug.

## Things AI got wrong along the way

- Suggested `gemini-2.5-flash` as the default model; it is no longer available to new users.
- Chose `gemini-3.8-flash` first, which was far too slow (35 s). Measured alternatives instead.
- The first dependency checker produced one finding per CVE (72 for one repo), which was unreadable.
- The secret finder flagged `Client(api_key=api_key)` in this project's own code as a password.
- UI bug: the filter buttons rendered as `[object HTMLButtonElement]` until it was looked at in a real browser.
