"use strict";
/*
 * InternShield 2.0 — Frontend application
 * Security contract:
 *   - ALL dynamic text goes through textContent / createTextNode — never innerHTML.
 *   - Attacker-controlled email content can NEVER execute as script in this browser.
 *   - URLs are displayed as text only, never inserted as href or src values.
 */

// ── Helpers ──────────────────────────────────────────────────────────────────
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

/** Create a DOM element safely. kids can be strings, Nodes, or arrays thereof. */
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid ?? "")));
  }
  return el;
}

/** Create an inline SVG icon (paths are static, not from user data). */
function icon(paths, { w = 16, cls = "" } = {}) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("width", w);
  svg.setAttribute("height", w);
  svg.setAttribute("aria-hidden", "true");
  if (cls) svg.setAttribute("class", cls);
  paths.forEach(d => {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    svg.append(p);
  });
  return svg;
}

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const d = await r.json().catch(() => ({ error: "Unexpected server response" }));
  if (!r.ok) throw new Error(d.error || r.statusText);
  return d;
}

function toast(msg, type = "info") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "show";
  if (type === "err") t.style.borderColor = "var(--high)";
  else t.style.borderColor = "";
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.remove("show"), 2800);
}

const cls = l => l === "High Risk" ? "high" : l === "Medium Risk" ? "med" : "low";

const LEVEL_COLOR = {
  "High Risk": "var(--high)",
  "Medium Risk": "var(--med)",
  "Low Risk": "var(--low)"
};

// ── Theme toggle ──────────────────────────────────────────────────────────────
const html = document.documentElement;
let theme = localStorage.getItem("is-theme") || "dark";
html.setAttribute("data-theme", theme);
function applyTheme(t) {
  theme = t;
  html.setAttribute("data-theme", t);
  localStorage.setItem("is-theme", t);
  const moon = $(".icon-moon"), sun = $(".icon-sun");
  if (moon && sun) {
    moon.style.display = t === "dark" ? "" : "none";
    sun.style.display  = t === "light" ? "" : "none";
  }
}
applyTheme(theme);
$("#themeToggle").addEventListener("click", () => applyTheme(theme === "dark" ? "light" : "dark"));

// ── Navigation ────────────────────────────────────────────────────────────────
let activeView = "analyze";
let timer = null;

function show(v) {
  $$(".view").forEach(s => {
    const isActive = s.id === "v-" + v;
    s.hidden = !isActive;
    if (isActive) s.classList.add("active"); else s.classList.remove("active");
  });
  $$(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.view === v));
  activeView = v;
  clearInterval(timer);
  timer = null;
  if (v === "feed") { loadFeed(); timer = setInterval(loadFeed, 3000); }
  if (v === "dash") { loadDash(); timer = setInterval(loadDash, 3000); }
  if (v === "url")  { $("#url-input")?.focus(); }
}

$$(".nav-btn").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));

// Pause polling on hidden tab
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    clearInterval(timer); timer = null;
  } else if (activeView === "feed") {
    loadFeed(); timer = setInterval(loadFeed, 3000);
  } else if (activeView === "dash") {
    loadDash(); timer = setInterval(loadDash, 3000);
  }
});

// ── Risk gauge (animated SVG ring) ───────────────────────────────────────────
function makeGauge(score, level) {
  const NS = "http://www.w3.org/2000/svg";
  const r = 42, cx = 50, cy = 50, circ = 2 * Math.PI * r;
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 100 100");
  svg.setAttribute("class", "gauge-svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `Risk score: ${score} out of 100 — ${level}`);

  const mk = (t, a) => {
    const e = document.createElementNS(NS, t);
    for (const k in a) e.setAttribute(k, a[k]);
    return e;
  };

  const track = mk("circle", { cx, cy, r, class: "gauge-track" });
  const fill  = mk("circle", {
    cx, cy, r, class: "gauge-fill",
    stroke: LEVEL_COLOR[level],
    "stroke-dasharray": `${circ} ${circ}`,
    "stroke-dashoffset": circ  // start at 0, animate to filled
  });
  const scoreText = mk("text", { x: cx, y: cy - 4, "text-anchor": "middle", class: "gauge-score" });
  scoreText.textContent = score;
  const labelText = mk("text", { x: cx, y: cy + 12, "text-anchor": "middle", class: "gauge-label" });
  labelText.textContent = "/ 100";

  svg.append(track, fill, scoreText, labelText);

  // Animate after insertion
  requestAnimationFrame(() => requestAnimationFrame(() => {
    fill.setAttribute("stroke-dashoffset", circ - circ * score / 100);
  }));

  return svg;
}

// ── Annotated email body ──────────────────────────────────────────────────────
function annotated(body, spans) {
  const box = h("div", {
    class: "annotated-email",
    tabindex: "0",
    "aria-label": "Email text with flagged phrases highlighted"
  });
  let pos = 0;
  for (const s of spans || []) {
    if (s.start < pos) continue;
    if (s.start > pos) box.append(document.createTextNode(body.slice(pos, s.start)));
    const mark = document.createElement("mark");
    if (s.rule === "URL") mark.className = "url-mark";
    mark.setAttribute("title", s.rule);
    mark.textContent = body.slice(s.start, s.end);  // safe: textContent
    box.append(mark);
    pos = s.end;
  }
  box.append(document.createTextNode(body.slice(pos)));
  return box;
}

// ── Render full analysis result ───────────────────────────────────────────────
function renderResult(el, r, emailBody) {
  const frags = [];

  // ── Verdict block ──
  const badge = h("span", { class: `badge b-${cls(r.level)}` }, r.level);
  const verdictText = h("div", { class: "verdict-text" },
    h("div", { style: "margin-bottom:.5rem" }, badge),
    h("h3", {}, r.summary || r.level),
    h("p", {}, `Heuristic score: ${r.score}/100 — This is an indicator, not proof.`)
  );
  frags.push(h("div", { class: "verdict-block" },
    h("div", { class: "gauge-wrap" }, makeGauge(r.score, r.level)),
    verdictText
  ));

  // ── Annotated email body ──
  if (emailBody) {
    frags.push(
      h("div", { class: "result-section" },
        h("h3", {},
          icon(["M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"]),
          "Flagged phrases in email"
        ),
        annotated(emailBody, r.spans)
      )
    );
  }

  // ── Threat cards ──
  const findingsHead = h("h3", {},
    icon(["M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"]),
    `Warning Signs `,
    h("span", { class: "result-count" }, r.findings.length)
  );

  let findingContent;
  if (r.findings.length === 0) {
    findingContent = h("p", { style: "color:var(--low);font-size:.88rem;padding:.5rem 0" },
      "✓ No known fraud indicators found in this email."
    );
  } else {
    // FIX for B1: each finding is built as a separate element, NOT passed as array children
    const cards = document.createDocumentFragment();
    for (const f of r.findings) {
      const card = h("div", { class: `threat-card${f.weight < 0.3 ? " low-weight" : ""}` },
        h("div", { class: "threat-card-title" },
          document.createTextNode(f.title),
          h("span", { class: "mitre-tag" }, f.mitre)
        ),
        h("div", { class: "threat-card-meta" }, `${f.category}${f.count > 1 ? ` · seen ${f.count}×` : ""}`),
        h("div", { class: "threat-card-evidence" }, f.evidence || ""),
        h("div", { class: "threat-card-advice" }, f.advice)
      );
      cards.append(card);
    }
    findingContent = document.createElement("div");
    findingContent.append(cards);
  }
  frags.push(h("div", { class: "result-section" }, findingsHead, findingContent));

  // ── URL inspection ──
  if (r.urls && r.urls.length > 0) {
    const urlHead = h("h3", {},
      icon(["M10 13a5 5 0 007.54.54l3-3a5 5 0 00-7.07-7.07l-1.72 1.71", "M14 11a5 5 0 00-7.54-.54l-3 3a5 5 0 007.07 7.07l1.71-1.71"]),
      `Links Found `,
      h("span", { class: "result-count" }, r.urls.length)
    );
    const urlCards = document.createElement("div");
    for (const u of r.urls) {
      const flagEls = document.createElement("div");
      if (u.flags.length === 0) {
        // FIX for B2: clean URL — proper element, not string coercion
        const clean = h("div", { class: "url-clean" },
          icon(["M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"]),
          "No lexical red flags detected"
        );
        flagEls.append(clean);
      } else {
        for (const f of u.flags) {
          const pill = h("span", { class: "url-flag" },
            icon(["M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"]),
            f.title
          );
          flagEls.append(pill);
        }
      }
      const card = h("div", { class: "url-card" },
        h("div", { class: "url-card-host" }, u.url),
        flagEls
      );
      urlCards.append(card);
    }
    frags.push(h("div", { class: "result-section" }, urlHead, urlCards));
  }

  // ── Recommendations ──
  if (r.recommendations && r.recommendations.length > 0) {
    const recsHead = h("h3", {},
      icon(["M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2"]),
      "What To Do"
    );
    const recsList = h("ul", { class: "recs-list" },
      ...r.recommendations.map(rec => h("li", {}, rec))
    );
    frags.push(h("div", { class: "result-section" }, recsHead, recsList));
  }

  // ── Export button ──
  const exportBtn = h("button", { class: "btn-ghost", "aria-label": "Print or save as PDF" },
    icon(["M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"]),
    "Save as PDF"
  );
  exportBtn.addEventListener("click", () => window.print());
  frags.push(h("div", { class: "export-row" }, exportBtn));

  el.replaceChildren(...frags);
}

// ── Analyze view ──────────────────────────────────────────────────────────────
async function loadSamples() {
  try {
    const list = await api("/api/samples");
    window.SAMPLES = list;
    const sel = $("#sample");
    list.forEach((s, i) => {
      const opt = document.createElement("option");
      opt.value = i;
      opt.textContent = `[${s.label}] ${s.subject}`;
      sel.append(opt);
    });
  } catch { /* samples are optional */ }
}

$("#sample").addEventListener("change", e => {
  const s = window.SAMPLES?.[e.target.value];
  if (!s) return;
  $("#sender").value = s.sender;
  $("#subject").value = s.subject;
  $("#body").value = s.body;
});

$("#clear").addEventListener("click", () => {
  $("#form").reset();
  $("#form-err").hidden = true;
  const result = $("#result");
  result.replaceChildren(
    h("div", { class: "result-empty" },
      buildEmptyStateSVG(),
      h("h3", {}, "No scan yet"),
      h("p", {}, "Paste a suspicious email and click Scan Email."),
      buildTipRow()
    )
  );
});

function buildEmptyStateSVG() {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 80 80");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  const mk = (t, a, txt) => {
    const e = document.createElementNS(NS, t);
    for (const k in a) e.setAttribute(k, a[k]);
    if (txt) e.textContent = txt;
    return e;
  };
  svg.append(
    mk("circle", { cx: 40, cy: 40, r: 38, stroke: "var(--border)", "stroke-width": 2, "stroke-dasharray": "6 4" }),
    mk("path",   { d: "M40 20L26 27v10c0 8.4 5.9 16.3 14 18.7 8.1-2.4 14-10.3 14-18.7V27L40 20Z", fill: "var(--accent)", opacity: ".12", stroke: "var(--accent)", "stroke-width": "1.5" }),
    mk("path",   { d: "M34 40l4 4 8-8", stroke: "var(--accent)", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", opacity: ".6" })
  );
  return svg;
}

function buildTipRow() {
  const mk = (cls_, label) => h("div", { class: "tip" }, h("span", { class: `tip-dot ${cls_}` }), label);
  return h("div", { class: "tip-row" },
    mk("low", "Low — Likely legitimate"),
    mk("med", "Medium — Verify before acting"),
    mk("high", "High — Strong scam signals")
  );
}

$("#form").addEventListener("submit", async e => {
  e.preventDefault();
  const err = $("#form-err");
  err.hidden = true;
  const bodyVal = $("#body").value;
  if (!bodyVal.trim()) {
    err.textContent = "Please paste the email message text first. The message box is empty.";
    err.hidden = false;
    return;
  }

  const btn = $("#scanBtn");
  btn.disabled = true;

  $("#result").replaceChildren(
    h("div", { class: "scanning" },
      h("div", { class: "spinner" }),
      h("p", {}, "Analysing email…")
    )
  );

  try {
    const payload = {
      sender: $("#sender").value,
      subject: $("#subject").value,
      body: bodyVal
    };
    const r = await api("/api/analyze", { method: "POST", body: JSON.stringify(payload) });
    renderResult($("#result"), r, r.body);
  } catch (x) {
    $("#result").replaceChildren(
      h("div", { class: "scanning" },
        h("p", { style: "color:var(--high)" }, `Scan failed: ${x.message}`),
        h("p", {}, "Make sure the server is running and try again.")
      )
    );
  } finally {
    btn.disabled = false;
  }
});

// ── URL Scanner view ──────────────────────────────────────────────────────────
$("#url-form").addEventListener("submit", async e => {
  e.preventDefault();
  const rawUrl = $("#url-input").value.trim();
  const errEl = $("#url-err");
  errEl.hidden = true;

  if (!rawUrl) {
    errEl.textContent = "Please enter a URL.";
    errEl.hidden = false;
    return;
  }

  const resultEl = $("#url-result");
  resultEl.replaceChildren(h("div", { class: "scanning" }, h("div", { class: "spinner" })));

  try {
    // Analyse via the existing analyze endpoint — send the URL as the body text
    // so the backend's URL extraction runs on it. This is safe: the URL is never fetched.
    const r = await api("/api/analyze", {
      method: "POST",
      body: JSON.stringify({ subject: "", sender: "", body: rawUrl })
    });

    if (r.urls.length === 0) {
      resultEl.replaceChildren(h("p", { class: "muted-center" }, "No recognisable URL found. Make sure it starts with http://, https://, or www."));
      return;
    }

    const frags = [];
    for (const u of r.urls) {
      const flagsWrap = document.createElement("div");
      if (u.flags.length === 0) {
        flagsWrap.append(h("div", { class: "url-clean" },
          icon(["M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"]),
          "No suspicious signals detected."
        ));
      } else {
        for (const f of u.flags) {
          const pill = h("span", { class: "url-flag" },
            icon(["M12 9v2m0 4h.01"]),
            f.title
          );
          const detail = h("p", { style: "font-size:.8rem;margin-top:.5rem;color:var(--muted)" });
          // f.detail may contain user-controlled hostname — use textContent
          if (f.detail) detail.textContent = f.detail;
          flagsWrap.append(pill, detail);
        }
      }

      const verdict = u.flags.length === 0
        ? h("span", { class: "badge b-low", style: "margin-top:.5rem;display:inline-flex" }, "Clean")
        : h("span", { class: "badge b-high", style: "margin-top:.5rem;display:inline-flex" }, `${u.flags.length} signal${u.flags.length > 1 ? "s" : ""} found`);

      frags.push(h("div", { class: "url-card", style: "padding:1rem" },
        h("div", { class: "url-card-host" }, u.url),
        verdict,
        h("div", { style: "margin-top:.6rem" }, flagsWrap)
      ));
    }
    resultEl.replaceChildren(...frags);
  } catch (x) {
    resultEl.replaceChildren(h("p", { style: "color:var(--high);padding:1rem" }, x.message));
  }
});

// ── History view ──────────────────────────────────────────────────────────────
async function loadFeed() {
  const p = new URLSearchParams({ limit: 100 });
  if ($("#q").value) p.set("q", $("#q").value);
  if ($("#lvl").value) p.set("level", $("#lvl").value);
  try {
    const rows = await api("/api/analyses?" + p);
    const empty = $("#feed-empty");
    empty.hidden = rows.length > 0;
    $("#rows").replaceChildren(...rows.map(r => {
      const tr = h("tr", { tabindex: "0", "data-id": r.id },
        h("td", {}, r.created_at.replace("T", " ").slice(0, 19)),
        h("td", {}, h("span", { class: `badge b-${cls(r.level)}` }, r.level)),
        h("td", {}, String(r.score)),
        h("td", {}, r.subject),
        h("td", {}, r.sender),
        h("td", {}, String(r.findings)),
        h("td", {},
          h("button", {
            class: "btn-sm",
            "aria-label": "Delete this analysis",
            onclick: async ev => {
              ev.stopPropagation();
              if (!confirm("Delete this analysis?")) return;
              try {
                await api("/api/analyses/" + r.id, { method: "DELETE" });
                toast("Analysis deleted");
                loadFeed();
              } catch (x) { toast(x.message, "err"); }
            }
          },
            icon(["M3 6h18M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a1 1 0 011-1h4a1 1 0 011 1v2"], { w: 12 }),
            "Delete"
          )
        )
      );
      const open = () => openDrawer(r.id);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", k => k.key === "Enter" && open());
      return tr;
    }));
  } catch (x) {
    $("#rows").replaceChildren(
      h("tr", {}, h("td", { colspan: 7, style: "color:var(--high);text-align:center;padding:1rem" },
        `Could not load history: ${x.message}`
      ))
    );
  }
}

["q", "lvl"].forEach(id => {
  const el = $("#" + id);
  if (el) el.addEventListener("input", loadFeed);
});

// ── Detail drawer ─────────────────────────────────────────────────────────────
async function openDrawer(id) {
  const drawer = $("#drawer");
  const overlay = $("#drawer-overlay");
  drawer.hidden = false;
  overlay.hidden = false;
  $("#dr-body").replaceChildren(h("div", { class: "scanning" }, h("div", { class: "spinner" })));
  $("#dr-close").focus();
  try {
    const d = await api("/api/analyses/" + id);
    const meta = h("p", { class: "drawer-meta" });
    meta.textContent = `${d.sender}  ·  ${d.created_at.replace("T", " ").slice(0, 19)} UTC`;
    const preview = h("div", { class: "annotated-email", style: "margin-bottom:1.25rem;max-height:120px" });
    preview.textContent = d.preview;  // safe: redacted server-side
    const resultBox = document.createElement("div");
    renderResult(resultBox, d.result, null);
    const subj = h("h3", { style: "margin-bottom:.25rem" });
    subj.textContent = d.subject;
    $("#dr-body").replaceChildren(subj, meta, preview, resultBox);
  } catch (x) {
    $("#dr-body").replaceChildren(h("p", { style: "color:var(--high)" }, x.message));
  }
}

function closeDrawer() {
  $("#drawer").hidden = true;
  $("#drawer-overlay").hidden = true;
}
$("#dr-close").addEventListener("click", closeDrawer);
$("#drawer-overlay").addEventListener("click", closeDrawer);
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

// ── Dashboard view ────────────────────────────────────────────────────────────
async function loadDash() {
  try {
    const s = await api("/api/stats");
    const L = s.by_level;

    // KPI cards
    const kpiData = [
      { label: "Total Scanned",   value: s.total,         color: "var(--accent)",  icon: ["M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2"] },
      { label: "High Risk",       value: L["High Risk"],   color: "var(--high)",   icon: ["M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"] },
      { label: "Medium Risk",     value: L["Medium Risk"], color: "var(--med)",    icon: ["M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"] },
      { label: "Low Risk",        value: L["Low Risk"],    color: "var(--low)",    icon: ["M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"] },
      { label: "Avg Risk Score",  value: s.avg_score,      color: "var(--purple)", icon: ["M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z"] },
    ];
    $("#kpis").replaceChildren(...kpiData.map(k => {
      const ic = icon(k.icon);
      const card = h("div", { class: "kpi-card" },
        h("div", { class: "kpi-icon", style: `background:${k.color}22` }, ic),
        h("div", { class: "kpi-value", style: `color:${k.color}` }, String(k.value)),
        h("div", { class: "kpi-label" }, k.label)
      );
      ic.style.color = k.color;
      return card;
    }));

    // Donut chart
    drawDonut(L, s.total);

    // Top indicators horizontal bars
    const topEl = $("#top-bars");
    if (s.top_indicators.length === 0) {
      topEl.replaceChildren(h("p", { style: "color:var(--muted);font-size:.88rem;padding:.5rem 0" },
        "No data yet. Load demo emails from the controls below."
      ));
    } else {
      const maxCount = Math.max(1, ...s.top_indicators.map(t => t.count));
      topEl.replaceChildren(...s.top_indicators.map(t => {
        const pct = Math.round(t.count / maxCount * 100);
        const row = h("div", { class: "hbar-row" },
          h("div", { class: "hbar-label", title: t.title }, t.title),
          h("div", { class: "hbar-count" }, String(t.count))
        );
        const track = h("div", { class: "hbar-track" },
          h("div", { class: "hbar-fill", style: `width:0%` })
        );
        row.append(track);
        // Animate after paint
        requestAnimationFrame(() => requestAnimationFrame(() => {
          const fill = track.querySelector(".hbar-fill");
          if (fill) fill.style.width = pct + "%";
        }));
        return row;
      }));
    }

    // Recent activity
    buildRecentActivity();

  } catch (x) {
    $("#kpis").replaceChildren(h("p", { style: "color:var(--high)" },
      `Could not load statistics: ${x.message}`
    ));
  }
}

function drawDonut(L, total) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = $("#donut-svg");
  const legend = $("#donut-legend");
  svg.textContent = "";
  legend.replaceChildren();

  if (total === 0) {
    const txt = document.createElementNS(NS, "text");
    txt.setAttribute("x", "100"); txt.setAttribute("y", "105");
    txt.setAttribute("text-anchor", "middle");
    txt.setAttribute("font-size", "12");
    txt.setAttribute("fill", "var(--muted)");
    txt.textContent = "No data";
    svg.append(txt);
    return;
  }

  const data = [
    { label: "High Risk",   count: L["High Risk"],   color: "var(--high)"   },
    { label: "Medium Risk", count: L["Medium Risk"],  color: "var(--med)"    },
    { label: "Low Risk",    count: L["Low Risk"],     color: "var(--low)"    },
  ].filter(d => d.count > 0);

  const cx = 100, cy = 100, r = 70, inner = 46;
  let angle = -Math.PI / 2;

  const mk = (t, a) => {
    const e = document.createElementNS(NS, t);
    for (const k in a) e.setAttribute(k, a[k]);
    return e;
  };

  for (const slice of data) {
    const frac = slice.count / total;
    const sweep = frac * 2 * Math.PI;
    const x1 = cx + r * Math.cos(angle), y1 = cy + r * Math.sin(angle);
    const x2 = cx + r * Math.cos(angle + sweep), y2 = cy + r * Math.sin(angle + sweep);
    const xi1 = cx + inner * Math.cos(angle + sweep), yi1 = cy + inner * Math.sin(angle + sweep);
    const xi2 = cx + inner * Math.cos(angle), yi2 = cy + inner * Math.sin(angle);
    const large = sweep > Math.PI ? 1 : 0;
    const path = mk("path", {
      d: `M${x1} ${y1} A${r} ${r} 0 ${large} 1 ${x2} ${y2} L${xi1} ${yi1} A${inner} ${inner} 0 ${large} 0 ${xi2} ${yi2} Z`,
      fill: slice.color, opacity: ".9"
    });
    svg.prepend(path);
    angle += sweep;
  }

  // Center label
  const totalTxt = mk("text", { x: cx, y: cy - 6, "text-anchor": "middle", "font-size": "22", "font-weight": "700", fill: "var(--text)" });
  totalTxt.textContent = total;
  const lbl = mk("text", { x: cx, y: cy + 12, "text-anchor": "middle", "font-size": "10", fill: "var(--muted)" });
  lbl.textContent = "total";
  svg.append(totalTxt, lbl);

  // Legend
  for (const d of data) {
    const item = h("div", { class: "legend-item" },
      h("span", { class: "legend-dot", style: `background:${d.color}` }),
      h("span", { class: "legend-label" }, d.label),
      h("span", { class: "legend-count" }, `(${d.count})`)
    );
    legend.append(item);
  }
}

async function buildRecentActivity() {
  const actEl = $("#recent-activity");
  try {
    const rows = await api("/api/analyses?limit=8");
    if (rows.length === 0) {
      actEl.replaceChildren(h("p", { style: "color:var(--muted);font-size:.88rem" }, "No scans yet."));
      return;
    }
    actEl.replaceChildren(...rows.map(r => {
      const item = h("div", { class: "activity-item" },
        h("span", { class: "activity-dot", style: `background:${LEVEL_COLOR[r.level]}` }),
        h("span", { class: "activity-subject" }, r.subject || "(no subject)"),
        h("span", { class: `badge b-${cls(r.level)}`, style: "font-size:.72rem" }, r.level),
        h("span", { class: "activity-time" }, r.created_at.slice(11, 19) + " UTC")
      );
      return item;
    }));
  } catch {
    actEl.replaceChildren(h("p", { style: "color:var(--muted);font-size:.88rem" }, "Could not load activity."));
  }
}

// Demo controls
$("#seed").addEventListener("click", async () => {
  try {
    const r = await api("/api/demo/seed", { method: "POST" });
    toast(`✓ Loaded ${r.seeded} demo emails`);
    loadDash();
  } catch (x) { toast(x.message, "err"); }
});

$("#reset").addEventListener("click", async () => {
  if (!confirm("Delete all stored analyses? This cannot be undone.")) return;
  try {
    await api("/api/demo/reset", { method: "POST" });
    toast("All analyses cleared");
    loadDash();
    loadFeed();
  } catch (x) { toast(x.message, "err"); }
});

// ── Startup ───────────────────────────────────────────────────────────────────
api("/api/config").then(c => {
  $("#demo").hidden = !c.demo_mode;
}).catch(() => {});

loadSamples();
show("analyze");
