# DESIGN.md

> DRAFT: edit every section into your own words before committing. Sections marked **[YOU]** need your own input.

## 1. Who the user is

**Primary user: a developer on a small team (2-5 people) who also acts as the "security person" by default.**

- They ship quickly, rely on third-party libraries and rarely have time for a security audit.
- They are not a security expert. Words like "CVE" or "transitive dependency" need a short plain explanation.
- They open this tool right before a release or after inheriting an unfamiliar repo, and want to know "is anything dangerous in here, and what do I fix first?"
- They are usually busy, so they won't read a long report.

## 2. What they must understand within 30 seconds

Opening a finished scan, the user should know three things without scrolling:

1. **How bad is it?** Counts by severity (critical / high / medium / low).
2. **What do I fix first, and why?** An AI-written summary of the top 3 fixes.
3. **Can I trust this?** Every finding shows its evidence (file, line, package, CVE). The AI summary is visibly separate from the findings and labelled as a summary.

If the scan found nothing, the page says so clearly ("No issues found by the 3 checks run") and lists which checks ran, so "clean" is not confused with "not checked".

## 3. The two screens


### Screen 1: Scans page
```
+--------------------------------------------------+
| Security Review                [ Upload repo .zip ]|
+--------------------------------------------------+
| Repo        Status     Date         C  H  M  L    |
| shop-api    done       12 Dec 10:42  1  4  2  0   |
| notes-app   running... 12 Dec 10:45  -  -  -  -   |
| old-repo    failed     12 Dec 09:10  (error)      |
+--------------------------------------------------+
Empty state: "No scans yet. Upload a repo .zip to start."
```
- One row per scan; clicking a row opens the detail page.
- Severity counts are coloured chips, and the status text is always shown, so colour is never the only signal.

### Screen 2: Scan detail page
```
+--------------------------------------------------+
| < Scans    shop-api   [done]                      |
+--------------------------------------------------+
| AI summary (top 3 fixes)                          |
|  1. Rotate the exposed AWS keys ... because ...   |
|  2. ...                                           |
+--------------------------------------------------+
| Filter: [all] [critical] [high] [medium] [low]    |
| Severity  Title                    File:line      |
| high      AWS access key ID        settings.py:8  |  <- click
| high      Password in Dockerfile   Dockerfile:3   |
+--------------------------------------------------+
| Evidence panel (for the selected finding)         |
|  File: config/settings.py   Line: 8               |
|  Value: AKIA********LE (masked)                   |
|  Fix: Revoke and rotate, then load from env var   |
+--------------------------------------------------+
While running: progress bar + "Running secret finder..."
Failed: error message and a "Try again" hint.
LLM unavailable: findings still shown, banner "AI summary unavailable".
```

## 4. Key design decisions

1. **Findings come only from deterministic skills, never from the LLM.** The LLM only chooses which skills to run and writes a summary. This keeps results reproducible and means a prompt injection in a repo can't invent or hide findings.
2. **Secrets are always masked**, in the database, API, UI, logs and the LLM prompt.
3. **The UI is plain HTML and JavaScript served by the API.** No build step, one container, and enough for a table and a polling loop. "Usable beats pretty."
4. **Polling every 2 seconds for progress.** Simpler than server-sent events (a stretch goal) and good enough for scans that take seconds.
5. **Specific secret patterns, not entropy detection.** Fewer false positives on things like checksums, at the cost of missing unusual secret formats (listed in the README's limitations).
6. **The scan still succeeds if the LLM fails.** Findings are saved first, and the summary is an optional extra.

## 5. One design choice I changed after building

I originally returned one finding per CVE. When I ran the tool on shop-api it produced 72 findings, with 22 for axios alone. This broke the "understand it within 30 seconds" goal, so I grouped dependency findings per package. The CVE list stays in the evidence, with one recommended upgrade version.

I originally returned one finding per CVE. When I ran the tool on shop-api it produced 72 findings, 22 for axios alone, which broke the "understand it in 30 seconds" goal. After seeing that real output I grouped dependency findings per package, with the CVE list in the evidence and one recommended upgrade version. Shop-api now shows 17 findings.
Template:
> I originally planned ___. After building ___ I noticed ___, so I changed it to ___.