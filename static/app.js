/* Security Review UI: plain JavaScript, no build step.
 *
 * SECURITY RULE: text that comes from a scanned repo (file paths, code lines,
 * package names) is untrusted. We only ever put it on the page with
 * textContent (via el()), never as HTML. A test scans this file for HTML-insertion APIs.
 */
"use strict";

const SEVERITIES = ["critical", "high", "medium", "low"];
const SKILL_LABELS = { secrets: "Secret finder", config: "Dockerfile check", dependencies: "Dependency check" };
const POLL_MS = 1500;
const app = document.getElementById("app");
let pollTimer = null;

/* ---------- small helpers ---------- */
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === false || value == null) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/* Replace a node's children; accepts nested lists and ignores null/false. */
function put(parent, ...kids) {
  parent.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

async function api(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch (err) {
    throw new Error("Cannot reach the server. Is it running?");
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try { const body = await response.json(); if (body.detail) detail = String(body.detail); } catch (_) { /* keep default */ }
    throw new Error(detail);
  }
  return response.json();
}

function formatDate(iso) {
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function sevChip(sev, count) {
  const text = count === undefined ? sev : `${sev[0].toUpperCase()} ${count}`;
  return el("span", { class: `chip sev-${sev}${count === 0 ? " zero" : ""}`, title: `${count ?? ""} ${sev}`.trim() }, text);
}

function statusBadge(status) {
  return el("span", { class: `badge ${status}` }, status);
}

function notice(kind, title, text) {
  return el("div", { class: `notice ${kind}`, role: kind === "error" ? "alert" : "status" },
    el("strong", {}, title), text);
}

function stopPolling() { if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; } }
function isActive(scan) { return scan.status === "queued" || scan.status === "running"; }

/* ---------- scans page ---------- */
async function renderList() {
  put(app, el("p", { class: "muted" }, el("span", { class: "spinner" }), "Loading scans..."));
  let scans;
  try { scans = await api("/api/scans"); }
  catch (err) {
    put(app, notice("error", "Could not load scans", err.message),
      el("button", { onclick: renderList }, "Try again"));
    return;
  }
  const message = el("div", { id: "upload-message" });
  const fileInput = el("input", { type: "file", accept: ".zip,application/zip", id: "file", "aria-label": "Repository zip file" });
  const button = el("button", { class: "primary", type: "submit" }, "Scan this repo");
  const form = el("form", { class: "upload" }, fileInput, button);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    put(message, );
    const file = fileInput.files[0];
    if (!file) { put(message, notice("warn", "Choose a file first", "Pick a .zip of your repository.")); return; }
    if (!file.name.toLowerCase().endsWith(".zip")) { put(message, notice("error", "Only .zip files are accepted", "")); return; }
    button.disabled = true; button.textContent = "Uploading...";
    try {
      const body = new FormData(); body.append("file", file);
      const scan = await api("/api/scans", { method: "POST", body });
      location.hash = `#/scan/${scan.id}`;
    } catch (err) {
      put(message, notice("error", "Upload failed", err.message));
      button.disabled = false; button.textContent = "Scan this repo";
    }
  });

  let listing;
  if (scans.length === 0) {
    listing = el("div", { class: "empty" }, el("strong", {}, "No scans yet."), el("br"),
      "Upload a repository .zip above to start your first scan.");
  } else {
    const rows = scans.map((scan) => {
      const open = () => { location.hash = `#/scan/${scan.id}`; };
      const row = el("tr", { class: "clickable", tabindex: "0", role: "link", "aria-label": `Open scan of ${scan.repo_name}`, onclick: open },
        el("td", {}, el("strong", {}, scan.repo_name)),
        el("td", {}, statusBadge(scan.status)),
        el("td", { class: "hide-sm" }, formatDate(scan.created_at)),
        el("td", {}, scan.status === "done"
          ? SEVERITIES.map((s) => sevChip(s, scan.counts[s]))
          : el("span", { class: "muted" }, scan.status === "failed" ? "no results" : "scanning...")));
      row.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      return row;
    });
    listing = el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "Repository"), el("th", {}, "Status"),
        el("th", { class: "hide-sm" }, "Date"), el("th", {}, "Findings"))),
      el("tbody", {}, rows)));
  }
  put(app, 
    el("h1", {}, "Scans"),
    el("div", { class: "card" }, el("h2", {}, "New scan"), form, message,
      el("p", { class: "muted" }, "Zip your repository folder and upload it. Nothing is executed; files are only read.")),
    el("div", { class: "card" }, listing));
  if (scans.some(isActive)) pollTimer = setTimeout(renderList, 2000);
}

/* ---------- scan detail page ---------- */
async function renderDetail(id) {
  put(app, el("p", { class: "muted" }, el("span", { class: "spinner" }), "Loading scan..."));
  let scan;
  try { scan = await api(`/api/scans/${encodeURIComponent(id)}`); }
  catch (err) {
    put(app, el("p", {}, el("a", { href: "#/" }, "< All scans")),
      notice("error", "Could not load this scan", err.message));
    return;
  }
  if (isActive(scan)) {
    put(app, 
      el("p", {}, el("a", { href: "#/" }, "< All scans")),
      el("h1", {}, scan.repo_name),
      el("div", { class: "card", role: "status" },
        el("p", {}, el("span", { class: "spinner" }), el("strong", {}, scan.status === "queued" ? "Waiting to start..." : "Scanning...")),
        el("p", { class: "muted" }, scan.progress || "Starting..."),
        el("p", { class: "muted" }, "This page updates by itself.")));
    pollTimer = setTimeout(() => renderDetail(id), POLL_MS);
    return;
  }
  if (scan.status === "failed") {
    put(app, 
      el("p", {}, el("a", { href: "#/" }, "< All scans")),
      el("h1", {}, scan.repo_name),
      notice("error", "This scan failed", scan.error || "Unknown error."),
      el("p", { class: "muted" }, "Fix the problem and upload the repository again."));
    return;
  }
  let findings = [];
  try { findings = await api(`/api/scans/${encodeURIComponent(id)}/findings`); }
  catch (err) {
    put(app, el("p", {}, el("a", { href: "#/" }, "< All scans")),
      notice("error", "Could not load findings", err.message));
    return;
  }
  drawDetail(scan, findings);
}

function drawDetail(scan, findings) {
  const state = { filter: "all", selected: null };
  const detailBox = el("div", { id: "evidence" });
  const tableBox = el("div", { class: "table-wrap" });
  const filterBox = el("div", { class: "filters", role: "group", "aria-label": "Filter by severity" });

  const errors = scan.skill_errors || {};
  const notices = [];
  for (const [name, message] of Object.entries(errors)) {
    if (name === "llm") continue;
    notices.push(notice("warn", `${SKILL_LABELS[name] || name} could not run`,
      [message, el("br"), "Findings from this check are missing from the list below."]));
  }

  let summaryCard;
  if (scan.summary_status === "ok" && scan.summary) {
    const hasFindings = findings.length > 0;  // with no findings the text is fixed, not AI-written
    summaryCard = el("div", { class: "card" }, el("h2", {}, hasFindings ? "Fix these first" : "Result"),
      hasFindings ? el("p", { class: "muted" }, "Written by AI from the findings below. The findings table is the source of truth.") : null,
      el("pre", { class: "summary" }, scan.summary));
  } else if (scan.summary_status === "ok") {
    summaryCard = null;
  } else {
    summaryCard = notice("warn", "AI summary unavailable",
      [errors.llm || "", errors.llm ? el("br") : null,
        "The findings below are complete; only the AI explanation is missing."]);
  }

  function drawTable() {
    const shown = findings.filter((f) => state.filter === "all" || f.severity === state.filter);
    if (findings.length === 0) {
      put(tableBox, el("div", { class: "empty" }, el("strong", {}, "No findings."), el("br"),
        `Checks that ran: ${scan.skills_run.map((s) => SKILL_LABELS[s] || s).join(", ") || "none"}.`));
      return;
    }
    if (shown.length === 0) {
      put(tableBox, el("div", { class: "empty" }, `No ${state.filter} findings.`));
      return;
    }
    const rows = shown.map((f) => {
      const select = () => { state.selected = f.id; drawTable(); drawEvidence(); detailBox.scrollIntoView({ behavior: "smooth", block: "nearest" }); };
      const row = el("tr", { class: `clickable${state.selected === f.id ? " selected" : ""}`, tabindex: "0", role: "button",
        "aria-pressed": String(state.selected === f.id), onclick: select },
        el("td", {}, sevChip(f.severity)), el("td", {}, f.title),
        el("td", { class: "hide-sm" }, el("code", {}, f.line ? `${f.file}:${f.line}` : f.file)),
        el("td", { class: "hide-sm" }, SKILL_LABELS[f.skill] || f.skill));
      row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(); } });
      return row;
    });
    put(tableBox, el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "Severity"), el("th", {}, "Problem"),
        el("th", { class: "hide-sm" }, "Where"), el("th", { class: "hide-sm" }, "Check"))),
      el("tbody", {}, rows)));
  }

  function drawFilters() {
    const make = (value, label) => el("button", { type: "button", "aria-pressed": String(state.filter === value),
      onclick: () => { state.filter = value; drawFilters(); drawTable(); } }, label);
    put(filterBox, make("all", `All (${findings.length})`),
      SEVERITIES.map((s) => make(s, `${s} (${scan.counts[s]})`)));
  }

  function drawEvidence() {
    const f = findings.find((x) => x.id === state.selected);
    if (!f) {
      put(detailBox, findings.length
        ? el("p", { class: "muted" }, "Click a finding to see its evidence and how to fix it.") : "");
      return;
    }
    put(detailBox, el("div", { class: "card", id: "evidence-card" },
      el("h2", {}, f.title),
      el("dl", { class: "kv" },
        el("dt", {}, "Severity"), el("dd", {}, sevChip(f.severity)),
        el("dt", {}, "File"), el("dd", {}, el("code", {}, f.file)),
        f.line ? [el("dt", {}, "Line"), el("dd", {}, String(f.line))] : null,
        el("dt", {}, "Found by"), el("dd", {}, SKILL_LABELS[f.skill] || f.skill)),
      evidenceBody(f),
      el("div", { class: "fixbox" }, el("strong", {}, "Suggested fix: "), f.fix)));
  }

  put(app, 
    el("p", {}, el("a", { href: "#/" }, "< All scans")),
    el("div", { class: "head" }, el("h1", {}, scan.repo_name),
      el("span", { class: "muted" }, `${statusBadgeText(scan)} ${formatDate(scan.created_at)}`)),
    el("div", { class: "counts", "aria-label": "Findings by severity" }, SEVERITIES.map((s) => sevChip(s, scan.counts[s]))),
    el("div", { style: "height:14px" }),
    notices, summaryCard,
    el("div", { class: "card" }, el("h2", {}, "Findings"), filterBox, tableBox),
    detailBox);
  drawFilters(); drawTable(); drawEvidence();
}

function statusBadgeText(scan) { return scan.status === "done" ? "Scanned" : scan.status; }

function evidenceBody(f) {
  const e = f.evidence || {};
  if (f.skill === "dependencies") {
    const vulns = Array.isArray(e.vulnerabilities) ? e.vulnerabilities : [];
    return el("div", {},
      el("dl", { class: "kv" },
        el("dt", {}, "Package"), el("dd", {}, `${e.package} ${e.installed_version} (${e.ecosystem})`),
        el("dt", {}, "Upgrade to"), el("dd", {}, e.fixed_version ? `${e.fixed_version} or later` : "No fixed version listed"),
        el("dt", {}, "Known issues"), el("dd", {}, String(e.vulnerability_count ?? vulns.length))),
      vulns.length ? el("div", { class: "table-wrap" }, el("table", { class: "vulns" },
        el("thead", {}, el("tr", {}, el("th", {}, "CVE / ID"), el("th", {}, "Severity"), el("th", {}, "Fixed in"))),
        el("tbody", {}, vulns.map((v) => el("tr", {},
          el("td", {}, osvLink(v)),
          el("td", {}, sevChip(v.severity), String(v.severity_source || "").startsWith("unknown")
            ? el("span", { class: "muted", title: "OSV gave no severity, so medium was assumed" }, " (assumed)") : null),
          el("td", {}, v.fixed_version || "none listed")))))) : null);
  }
  const pairs = [];
  if (e.masked_value) pairs.push(["Value (masked)", el("code", {}, e.masked_value)]);
  if (e.variable) pairs.push(["Variable", el("code", {}, e.variable)]);
  if (e.value !== undefined) pairs.push(["Value", el("code", {}, String(e.value))]);
  if (e.instruction) pairs.push(["Instruction", el("code", {}, e.instruction)]);
  return el("div", {},
    pairs.length ? el("dl", { class: "kv" }, pairs.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])) : null,
    e.snippet ? [el("p", { class: "muted" }, "Line in the file (secret hidden):"), el("pre", { class: "code" }, e.snippet)] : null);
}

function osvLink(v) {
  const label = (v.cve && v.cve.length ? v.cve.join(", ") : v.vuln_id) || "advisory";
  const ok = typeof v.reference === "string" && v.reference.startsWith("https://osv.dev/");
  return ok ? el("a", { href: v.reference, target: "_blank", rel: "noopener noreferrer" }, label) : label;
}

/* ---------- router ---------- */
function route() {
  stopPolling();
  const match = location.hash.match(/^#\/scan\/([A-Za-z0-9]+)$/);
  if (match) renderDetail(match[1]); else renderList();
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", route);
route();
