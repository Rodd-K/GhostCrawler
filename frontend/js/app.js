/* GhostCrawl dashboard.
 * SECURITY: all API data is inserted with textContent / DOM nodes only (never innerHTML),
 * and indicators are shown defanged and never as links. Keep it that way. */
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(props)) {
    if (val == null || val === false) continue;
    if (key === "class") node.className = val;
    else if (key.startsWith("on") && typeof val === "function") node.addEventListener(key.slice(2), val);
    else node.setAttribute(key, val === true ? "" : String(val));
  }
  for (const child of children.flat()) if (child != null && child !== false) node.append(child);
  return node;
}
const clear = (node) => node.replaceChildren();

/* ---------- API ---------- */
async function api(path, { method = "GET", body } = {}) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch("/api" + path, opts);
  } catch {
    throw new Error("Cannot reach the GhostCrawl backend. Is uvicorn running?");
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const j = await res.json();
      if (typeof j.detail === "string") detail = j.detail;
    } catch { /* keep default */ }
    throw new Error(detail);
  }
  return res.json();
}

/* ---------- formatting ---------- */
function timeAgo(iso) {
  if (!iso) return "–";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} hr ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} d ago`;
  return new Date(iso).toLocaleDateString();
}
const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour12: false });
const pad2 = (n) => String(n ?? 0).padStart(2, "0");
const fmtDate = (d) => d || "–";

function defang(type, value) {
  if (type === "url") return value.replace(/^http/i, "hxxp").replaceAll(".", "[.]");
  if (type === "domain" || type === "ipv4") return value.replaceAll(".", "[.]");
  return value;
}

const SEVERITY_CLASS = { High: "high", Medium: "medium", Low: "low" };
const STATUS_CLASS = { "Needs review": "review", Verified: "low", Archived: "archived" };
const tag = (text, cls) => el("span", { class: `tag ${cls}` }, text);

let toastTimer;
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 3200);
}

function showBanner(msg) {
  const b = $("#banner");
  b.textContent = msg || "";
  b.hidden = !msg;
}

/* ---------- navigation ---------- */
const TITLES = {
  overview: "Threat intelligence overview", findings: "Intelligence findings", sources: "Monitored sources",
  terminal: "Collector terminal", reports: "Investigation reports", settings: "System settings",
};
function showView(v) {
  if (!TITLES[v]) v = "overview";
  $$(".view").forEach((x) => x.classList.toggle("active", x.id === v));
  $$(".nav button").forEach((x) => x.classList.toggle("active", x.dataset.view === v));
  $("#pageTitle").textContent = TITLES[v];
  $("#crumb").textContent = v.toUpperCase();
  if (location.hash !== "#" + v) history.replaceState(null, "", "#" + v);
}

/* ---------- terminal ---------- */
const TAG_CLASS = { INIT: "info", FETCH: "info", PARSE: "ok", STORE: "ok", DONE: "ok", REVIEW: "warn", ERROR: "err" };

function renderLog(container, scan) {
  clear(container);
  if (!scan) {
    container.append(
      el("div", { class: "log" }, el("span", { class: "info" }, "[IDLE] "), "No scans yet. Press “Run CISA KEV scan” to collect."),
      el("div", { class: "log" }, el("span", { class: "cursor" })),
    );
    return;
  }
  for (const e of scan.log) {
    container.append(el("div", { class: "log" },
      el("span", { class: "time" }, `[${clock(e.t)}] `),
      el("span", { class: TAG_CLASS[e.tag] || "info" }, `[${e.tag}] `),
      e.msg));
  }
  const running = scan.status === "queued" || scan.status === "running";
  container.append(el("div", { class: "log" }, el("span", { class: "info" }, running ? "[WORK] " : "[IDLE] "),
    running ? "Scan in progress…" : "Awaiting next collection", el("span", { class: "cursor" })));
  container.scrollTop = container.scrollHeight;
}

function renderScanUi(scan) {
  renderLog($("#overviewTerm"), scan);
  renderLog($("#terminalBox"), scan);
  $("#overviewTermTitle").textContent = scan ? `ghostcrawl://collector/scan-${pad2(scan.id)}` : "ghostcrawl://collector";
  const t = $("#scanTag");
  const map = { completed: ["NOMINAL", "low"], failed: ["FAILED", "high"], running: ["RUNNING", "running"], queued: ["QUEUED", "running"] };
  const [label, cls] = scan ? map[scan.status] || ["IDLE", "review"] : ["IDLE", "review"];
  t.className = `tag ${cls}`;
  t.textContent = label;
  $("#sysScan").textContent = scan ? `Last scan: ${scan.status}, ${timeAgo(scan.finished_at || scan.created_at)}` : "Last scan: never";
  $("#scanBtn").disabled = !!scan && (scan.status === "queued" || scan.status === "running");
}

/* ---------- stats / sources / activity ---------- */
function sourceRow(s) {
  return el("div", { class: "source" },
    el("div", { class: "source-mark" }, s.name[0]),
    el("div", { class: "source-info" }, el("div", { class: "source-name" }, s.name), el("div", { class: "source-desc" }, s.description)),
    el("span", { class: `source-state ${s.status}` }, s.status.toUpperCase()));
}

async function loadSources() {
  const sources = await api("/sources");
  const pad = (n) => pad2(n);
  const ready = sources.filter((s) => s.status === "ready").length;
  const ov = $("#overviewSources"), reg = $("#sourceRegistry");
  clear(ov); clear(reg);
  sources.slice(0, 5).forEach((s) => ov.append(sourceRow(s)));
  sources.forEach((s) => reg.append(sourceRow(s)));
  $("#srcTotal").textContent = `${pad(sources.length)} total`;
  $("#sTotal").textContent = pad(sources.length);
  $("#sReady").textContent = pad(ready);
}

async function loadStats() {
  const s = await api("/stats");
  $("#mSources").textContent = `${pad2(s.sources_ready)}/${pad2(s.sources_total)}`;
  $("#mNew").textContent = s.new_24h;
  $("#mReview").textContent = s.needs_review;
  $("#mReviewFoot").textContent = s.high_severity ? `${s.high_severity} high severity waiting` : "Human verification required";
  $("#mTotal").textContent = s.findings_total;
  $("#sysCollector").textContent = "Collector: CISA KEV";
  renderScanUi(s.last_scan);
  return s.last_scan;
}

async function loadActivity() {
  const events = await api("/activity");
  const feed = $("#activityFeed");
  clear(feed);
  if (!events.length) feed.append(el("div", { class: "small" }, "No activity yet."));
  events.forEach((e) => feed.append(el("div", { class: "feed-item" },
    el("div", { class: "feed-title" }, e.title), el("div", { class: "feed-meta" }, `${e.meta} · ${timeAgo(e.at)}`))));
}

/* ---------- findings ---------- */
function findingRow(f, full) {
  const open = () => openDetail(f.id);
  const tr = el("tr", { class: "clickable", onclick: open },
    el("td", {}, el("button", { class: "rowlink", type: "button", title: f.title, onclick: (e) => { e.stopPropagation(); open(); } }, f.title)),
    el("td", {}, f.type));
  if (full) tr.append(el("td", {}, f.source_name));
  tr.append(el("td", {}, tag(f.severity, SEVERITY_CLASS[f.severity] || "low")),
    el("td", {}, tag(f.status, STATUS_CLASS[f.status] || "review")));
  if (full) tr.append(el("td", {}, fmtDate(f.published_at)));
  return tr;
}

function emptyRow(cols, text, isErr = false) {
  return el("tr", {}, el("td", { colspan: cols, class: isErr ? "empty err" : "empty" }, text));
}

async function loadRecent() {
  const body = $("#recentRows");
  try {
    const data = await api("/findings?limit=5");
    clear(body);
    if (!data.items.length) body.append(emptyRow(4, "No findings yet. Run a scan to collect some."));
    data.items.forEach((f) => body.append(findingRow(f, false)));
  } catch (e) {
    clear(body); body.append(emptyRow(4, e.message, true));
  }
}

const fstate = { q: "", severity: "", status: "", offset: 0, limit: 25, total: 0 };

async function loadFindings() {
  const body = $("#allRows");
  const params = new URLSearchParams({ limit: fstate.limit, offset: fstate.offset });
  for (const k of ["q", "severity", "status"]) if (fstate[k]) params.set(k, fstate[k]);
  try {
    const data = await api("/findings?" + params);
    fstate.total = data.total;
    clear(body);
    if (!data.items.length) body.append(emptyRow(6, "No matching findings."));
    data.items.forEach((f) => body.append(findingRow(f, true)));
    const from = data.total ? fstate.offset + 1 : 0;
    $("#pageInfo").textContent = `${from}–${fstate.offset + data.items.length} of ${data.total}`;
    $("#prevBtn").disabled = fstate.offset === 0;
    $("#nextBtn").disabled = fstate.offset + fstate.limit >= data.total;
  } catch (e) {
    clear(body); body.append(emptyRow(6, e.message, true));
  }
}

function resetAndLoad() { fstate.offset = 0; return loadFindings(); }

let searchTimer;
$("#searchInput").addEventListener("input", (e) => {
  fstate.q = e.target.value.trim();
  clearTimeout(searchTimer);
  searchTimer = setTimeout(resetAndLoad, 250);
});
$("#severityFilter").addEventListener("change", (e) => { fstate.severity = e.target.value; resetAndLoad(); });
$("#statusFilter").addEventListener("change", (e) => { fstate.status = e.target.value; resetAndLoad(); });
$("#prevBtn").addEventListener("click", () => { fstate.offset = Math.max(0, fstate.offset - fstate.limit); loadFindings(); });
$("#nextBtn").addEventListener("click", () => { fstate.offset += fstate.limit; loadFindings(); });

/* ---------- detail dialog ---------- */
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;

function kv(label, value) {
  return el("div", {}, el("dt", {}, label), el("dd", {}, value || "–"));
}

async function openDetail(id) {
  const dlg = $("#detail"), body = $("#detailBody");
  clear(body);
  body.append(el("p", {}, "Loading…"));
  if (!dlg.open) dlg.showModal();
  try {
    renderDetail(await api(`/findings/${id}`));
  } catch (e) {
    clear(body);
    body.append(el("p", { class: "err" }, e.message), closeButton());
  }
}

const closeButton = () => el("button", { class: "button secondary", type: "button", onclick: () => $("#detail").close() }, "Close");

function renderDetail(f) {
  const body = $("#detailBody");
  clear(body);

  const links = el("div", { class: "links" });
  if (CVE_RE.test(f.external_id)) {  // validated, so the URL can't be attacker-shaped
    links.append(el("a", { href: `https://nvd.nist.gov/vuln/detail/${f.external_id}`, target: "_blank", rel: "noopener noreferrer" }, "NVD record ↗"));
  }
  links.append(el("a", { href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", target: "_blank", rel: "noopener noreferrer" }, "CISA KEV catalogue ↗"));

  const iocs = el("ul", { class: "ioc-list" });
  f.indicators.forEach((i) => iocs.append(el("li", {}, el("span", { class: "ioc-type" }, i.type), el("span", { class: "mono" }, defang(i.type, i.value)))));

  const select = el("select", { class: "filter", id: "reviewStatus", "aria-label": "New status" },
    ...["Needs review", "Verified", "Archived"].map((s) => el("option", { value: s, selected: s === f.status }, s)));
  const note = el("textarea", { id: "reviewNote", maxlength: 2000, placeholder: "Analyst note (optional)…", "aria-label": "Analyst note" });
  const save = el("button", { class: "button", type: "button" }, "Save review");
  save.addEventListener("click", async () => {
    save.disabled = true;
    try {
      const updated = await api(`/findings/${f.id}/review`, { method: "POST", body: { status: select.value, note: note.value } });
      toast(`Marked ${updated.status.toLowerCase()}`);
      renderDetail(updated);
      refreshAll();
    } catch (e) {
      toast(e.message); save.disabled = false;
    }
  });

  const history = el("ul", { class: "history" });
  if (!f.reviews.length) history.append(el("li", {}, "No reviews yet."));
  f.reviews.forEach((r) => history.append(el("li", {}, `${r.status} · ${r.reviewer}`,
    r.note ? el("div", {}, r.note) : null, el("span", { class: "small" }, new Date(r.created_at).toLocaleString()))));

  body.append(
    el("div", { class: "detail-head" },
      el("div", {}, el("h2", { class: "detail-title", id: "detailTitle" }, f.title),
        el("div", { class: "detail-tags" }, tag(f.severity, SEVERITY_CLASS[f.severity] || "low"), tag(f.status, STATUS_CLASS[f.status] || "review"),
          f.ransomware_use ? tag("RANSOMWARE USE", "high") : null)),
      closeButton()),
    el("dl", { class: "kv" },
      kv("Identifier", f.external_id), kv("Vendor", f.vendor), kv("Product", f.product),
      kv("Added to catalogue", fmtDate(f.published_at)), kv("Remediation due", fmtDate(f.due_date)),
      kv("First seen here", new Date(f.first_seen).toLocaleString()), kv("Source", f.source_name)),
    el("h3", {}, "Description"), el("p", {}, f.description || "–"),
    el("h3", {}, "Required action"), el("p", {}, f.required_action || "–"),
    el("h3", {}, "Indicators (defanged)"), iocs,
    el("h3", {}, "Evidence"),
    el("div", { class: "note" }, "SHA-256 of the stored source record"), el("div", { class: "mono" }, f.evidence_sha256), links,
    el("h3", {}, "Analyst review"),
    el("div", { class: "note" }, "Severity is a provisional priority. Verify against the vendor advisory before acting or reporting externally."),
    el("div", { class: "review-form" }, note, el("div", { class: "review-row" }, select, save)),
    el("h3", {}, "Review history"), history);
}

/* ---------- scanning ---------- */
let polling = false;

async function pollScan(id) {
  if (polling) return;
  polling = true;
  try {
    for (let i = 0; i < 180; i++) {
      const scan = await api(`/scans/${id}`);
      renderScanUi(scan);
      if (scan.status === "completed") {
        toast(`Scan complete: ${scan.new_count} new, ${scan.updated_count} updated`);
        break;
      }
      if (scan.status === "failed") {
        toast("Scan failed: " + (scan.error || "unknown error"));
        break;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  } catch (e) {
    toast(e.message);
  } finally {
    polling = false;
    refreshAll();
  }
}

$("#scanBtn").addEventListener("click", async () => {
  const btn = $("#scanBtn");
  btn.disabled = true;
  try {
    const scan = await api("/scans", { method: "POST", body: { source: "cisa-kev" } });
    renderScanUi(scan);
    pollScan(scan.id);
  } catch (e) {
    toast(e.message);
    btn.disabled = false;
  }
});

$("#reportBtn").addEventListener("click", () => toast("Report generation is planned for a later version."));

/* ---------- boot ---------- */
async function refreshAll() {
  try {
    const [lastScan] = await Promise.all([loadStats(), loadSources(), loadActivity(), loadRecent(), loadFindings()]);
    showBanner("");
    $("#sysText").textContent = "Backend online";
    return lastScan;
  } catch (e) {
    $("#sysText").textContent = "Backend unreachable";
    showBanner(e.message);
    return null;
  }
}

async function loadSettings() {
  try {
    const h = await api("/health");
    $("#cfgVersion").textContent = `GhostCrawl v${h.version}`;
    $("#cfgEnv").textContent = h.env;
    $("#footerVer").textContent = `BUILD ${h.version} · LOCAL`;
  } catch { /* banner shown by refreshAll */ }
}

$$(".nav button").forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
$$("[data-goto]").forEach((b) => b.addEventListener("click", () => showView(b.dataset.goto)));
window.addEventListener("hashchange", () => showView(location.hash.slice(1)));
$("#detail").addEventListener("click", (e) => { if (e.target === e.currentTarget) e.currentTarget.close(); });

showView(location.hash.slice(1) || "overview");
loadSettings();
refreshAll().then((scan) => {
  if (scan && (scan.status === "queued" || scan.status === "running")) pollScan(scan.id);
});
