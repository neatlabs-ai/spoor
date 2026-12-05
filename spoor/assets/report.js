"use strict";
(function () {
  // All report data arrives as inert JSON. Nothing below ever assigns data to
  // innerHTML: every value is written with textContent / setAttribute, so a
  // hostile user agent or URL from a log can't execute in this page.
  const D = JSON.parse(document.getElementById("spoor-data").textContent);
  const SVGNS = "http://www.w3.org/2000/svg";
  const state = { defang: true, sev: new Set(["critical", "high", "medium", "low", "info"]), det: "", q: "",
                  supp: false, open: new Set(), showAllEnt: false };
  const SEV = ["critical", "high", "medium", "low", "info"];
  const SEVCLR = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)" };

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.appendChild(typeof kid === "string" || typeof kid === "number" ? document.createTextNode(String(kid)) : kid);
    }
    return el;
  }
  function s(tag, attrs) {
    const el = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
    return el;
  }
  const $ = (id) => document.getElementById(id);
  const fmtN = (n) => Number(n || 0).toLocaleString("en-US");
  function ts(v) { return v ? v.replace("T", " ").replace(/\.\d+/, "").replace("+00:00", "Z") : "—"; }
  function shortTs(v) { return v ? v.slice(11, 19) : ""; }
  function defang(v) {
    if (!v || !state.defang) return v || "";
    let out = String(v).replace(/^http/i, "hxxp");
    const i = out.lastIndexOf(".");
    if (/^[\w.\-:]+$/.test(out) && i > 0 && !/^(internal-ip|user|host)-/.test(out)) out = out.slice(0, i) + "[.]" + out.slice(i + 1);
    return out;
  }
  function verdictClass(score) { return score >= 70 ? "v-crit" : score >= 40 ? "v-high" : score >= 15 ? "v-med" : "v-low"; }
  function scoreColor(score) { return score >= 70 ? "var(--crit)" : score >= 40 ? "var(--high)" : score >= 15 ? "var(--med)" : "var(--text-3)"; }
  const tip = $("tip");
  function showTip(evt, title, rows) {
    tip.replaceChildren(h("div", { class: "t", text: title }),
      ...rows.map(([label, value, color]) => h("div", { class: "r" },
        h("b", { text: value }), color ? (() => { const i = h("i"); i.style.background = color; return i; })() : null,
        h("span", { text: label }))));
    tip.hidden = false;
    const x = Math.min(window.innerWidth - tip.offsetWidth - 12, evt.clientX + 14);
    const y = Math.min(window.innerHeight - tip.offsetHeight - 12, evt.clientY + 14);
    tip.style.left = x + "px"; tip.style.top = y + "px";
  }
  function hideTip() { tip.hidden = true; }

  // ------------------------------------------------------------------ header
  const share = D.meta.mode === "share";
  $("mode-pill").textContent = share ? "Share-safe (redacted)" : "Full detail · keep local";
  $("mode-pill").className = "pill " + (share ? "share" : "full");
  $("tlp").textContent = (share ? "TLP:GREEN · share-safe (redacted)" : "TLP:AMBER · contains internal log data") + ` · SPOOR ${D.meta.version}`;
  const served = D.meta.home === "/";
  if (served) {
    $("mode-pill").before(h("a", { class: "btn ghost small", href: "/", text: "← New hunt" }));
  }
  // Export menu. In the app every format is generated on this computer by SPOOR;
  // a saved .html file can still produce CSV / JSON / Markdown and print to PDF.
  (function exportMenu() {
    const btn = $("btn-export"), pop = $("export-menu");
    const items = [];
    const runId = served ? location.pathname.split("/").filter(Boolean).pop() : "";
    const mode = share ? "share" : "full";
    const fmts = D.export_formats || [];
    if (served) {
      fmts.forEach((f) => items.push(h("a", { class: "menu-item", role: "menuitem", href: `/export/${encodeURIComponent(runId)}/${f.id}?mode=${mode}` },
        h("b", { text: f.label }), h("span", { text: f.desc }))));
      if (!share) items.push(h("div", { class: "menu-note", text: "Exports follow this view. Open the share-safe view to export redacted copies." }));
    } else {
      items.push(h("button", { class: "menu-item", role: "menuitem", onclick: () => window.print() }, h("b", { text: "Print / Save as PDF" }), h("span", { text: "Uses your browser's print dialog." })));
      items.push(h("button", { class: "menu-item", role: "menuitem", onclick: exportCsv }, h("b", { text: "Findings CSV" }), h("span", { text: "One row per finding." })));
      items.push(h("button", { class: "menu-item", role: "menuitem", onclick: exportJson }, h("b", { text: "Full JSON" }), h("span", { text: "Everything in this report." })));
      items.push(h("div", { class: "menu-note", text: "For the designed PDF, Word, Excel, Markdown and STIX exports, use the SPOOR app or: spoor hunt <logs> --formats pdf,docx,xlsx,md,stix" }));
    }
    pop.replaceChildren(...items);
    const close = () => { pop.hidden = true; btn.setAttribute("aria-expanded", "false"); };
    btn.addEventListener("click", (e) => { e.stopPropagation(); pop.hidden = !pop.hidden; btn.setAttribute("aria-expanded", String(!pop.hidden)); });
    document.addEventListener("click", (e) => { if (!pop.contains(e.target)) close(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
  })();
  const banner = $("banner");
  banner.className = "banner " + (share ? "share" : "full");
  banner.textContent = share
    ? "Share-safe version: usernames, internal IPs and your hostnames are replaced with one-way aliases that cannot be reversed. Attacker IPs are kept because they are the indicators others need. Secrets in URLs were masked."
    : "This report contains raw data from your logs: IP addresses, usernames, URLs and user agents. Keep it on trusted machines. To hand it to someone outside your team, run SPOOR again with share-safe mode on. Secrets found in URLs (tokens, passwords, codes) were already masked.";

  $("btn-defang").addEventListener("click", (e) => {
    state.defang = !state.defang;
    e.currentTarget.setAttribute("aria-pressed", String(state.defang));
    e.currentTarget.textContent = "Indicators: " + (state.defang ? "defanged" : "live");
    renderEntities(); renderFindings(); renderStories();
  });

  // ------------------------------------------------------------------- hero
  const ents = D.entities;
  const likely = ents.filter((e) => e.score >= 70).length;
  const susp = ents.filter((e) => e.score >= 40 && e.score < 70).length;
  const live = D.findings.filter((f) => !f.suppressed);
  const crit = live.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const flaggedDocs = (D.injection || []).filter((d) => d.severity !== "none").length;
  const hl = $("headline");
  const contentOnly = !D.meta.event_count && D.injection;
  if (contentOnly) {
    const n = D.injection.length;
    if (flaggedDocs) hl.append(h("span", { class: "hl", text: `${flaggedDocs} of ${n} item${n === 1 ? "" : "s"}` }), " contain hidden or injected instructions.");
    else hl.append(h("span", { class: "ok", text: "No hidden instructions found" }), ` in ${n} item${n === 1 ? "" : "s"}.`);
  } else if (likely) {
    hl.append(h("span", { class: "hl", text: `${likely} source${likely > 1 ? "s" : ""}` }),
      ` behave${likely > 1 ? "" : "s"} like an agentic attack framework.`);
  } else if (susp) {
    hl.append(h("span", { class: "hl", text: `${susp} source${susp > 1 ? "s" : ""}` }), " show suspicious automation.");
  } else {
    hl.append(h("span", { class: "ok", text: "No agentic attack pattern found" }), " in these logs.");
  }
  const sub = [];
  if (contentOnly) sub.push("Content-only scan: no logs were analyzed, so this says nothing about attacks against your systems.");
  if (likely && susp) sub.push(`${susp} more show suspicious automation.`);
  if (!contentOnly) sub.push(`${fmtN(D.meta.event_count)} events from ${D.meta.files.length} file${D.meta.files.length === 1 ? "" : "s"}, ${ts(D.meta.range[0])} to ${ts(D.meta.range[1])}.`);
  if (!likely && !susp && !contentOnly) sub.push("That covers these logs only: check that the files include your login, API and egress logs.");
  $("subline").textContent = sub.join(" ");
  const kp = [
    [fmtN(D.meta.event_count), "Events analyzed"], [fmtN(D.meta.sources), "Sources seen"],
    [fmtN(likely), "Likely agentic", likely > 0], [fmtN(crit), "Critical + high findings", crit > 0],
    [fmtN(live.length), "Findings (not suppressed)"],
    [D.injection ? fmtN(flaggedDocs) : "—", D.injection ? "Content items flagged" : "Content not scanned", flaggedDocs > 0],
  ];
  $("kpis").replaceChildren(...kp.map(([v, l, a]) => h("div", { class: "kpi" + (a ? " alert" : "") }, h("div", { class: "v", text: v }), h("div", { class: "l", text: l }))));

  // ------------------------------------------------------------------ chart
  function renderChart() {
    const c = D.chart;
    const wrap = $("chart");
    const legend = $("legend");
    legend.replaceChildren(
      ...[["From flagged sources", "var(--series-flag)"], ["All other traffic", "var(--series-other)"]].map(([l, col]) => {
        const i = h("i"); i.style.background = col; return h("span", {}, i, l);
      }));
    if (!c || !c.buckets.length) { wrap.replaceChildren(h("div", { class: "empty", text: "No timestamped events to chart." })); return; }
    const W = 1160, H = 220, L = 44, R = 8, T = 10, B = 26;
    const n = c.buckets.length, bw = (W - L - R) / n;
    const max = Math.max(1, ...c.buckets.map((b) => b.flagged + b.other));
    const nice = (() => { const p = Math.pow(10, Math.floor(Math.log10(max))); const m = max / p; return (m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; })();
    const y = (v) => T + (H - T - B) * (1 - v / nice);
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Events over time, flagged versus other traffic" });
    const grid = s("g", { class: "grid" }), axis = s("g", { class: "axis" });
    for (let k = 0; k <= 4; k++) {
      const v = (nice / 4) * k, yy = y(v);
      grid.append(s("line", { x1: L, x2: W - R, y1: yy, y2: yy }));
      const t = s("text", { x: L - 8, y: yy + 4, "text-anchor": "end" }); t.textContent = fmtN(v); axis.append(t);
    }
    svg.append(grid);
    const bars = s("g");
    const gap = 2;
    c.buckets.forEach((b, i) => {
      const x = L + i * bw + 1, w = Math.max(1, bw - gap);
      // flagged anchored to the baseline, other stacked above with a 2px surface gap
      if (b.flagged) {
        const top = y(b.flagged);
        bars.append(roundTop(x, top, w, y(0) - top, "var(--series-flag)", !b.other));
      }
      if (b.other) {
        const base = y(b.flagged) - (b.flagged ? gap : 0), top = y(b.flagged + b.other) - (b.flagged ? gap : 0);
        if (base - top > 0.5) bars.append(roundTop(x, top, w, base - top, "var(--series-other)", true));
      }
      const hit = s("rect", { class: "hitbox", x: L + i * bw, y: T, width: bw, height: H - T - B, tabindex: 0,
        "aria-label": `${b.label}: ${b.flagged} flagged, ${b.other} other` });
      const show = (evt) => showTip(evt, `${ts(b.start)} – ${shortTs(b.end)}Z`, [
        ["From flagged sources", fmtN(b.flagged), "var(--series-flag)"], ["All other traffic", fmtN(b.other), "var(--series-other)"]]);
      hit.addEventListener("pointermove", show); hit.addEventListener("pointerleave", hideTip);
      hit.addEventListener("focus", (e) => { const r = e.target.getBoundingClientRect(); show({ clientX: r.left, clientY: r.top }); });
      hit.addEventListener("blur", hideTip);
      bars.append(hit);
    });
    svg.append(bars);
    const ticks = 6;
    for (let k = 0; k <= ticks; k++) {
      const i = Math.min(n - 1, Math.round((n - 1) * k / ticks));
      const t = s("text", { x: L + i * bw + bw / 2, y: H - 8, "text-anchor": k === 0 ? "start" : k === ticks ? "end" : "middle" });
      t.textContent = (c.buckets[i].start || "").slice(5, 16).replace("T", " "); axis.append(t);
    }
    svg.append(axis);
    wrap.replaceChildren(svg);
    // table view: every value reachable without hovering
    const tbl = h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Interval start (UTC)" }), h("th", { text: "From flagged sources" }), h("th", { text: "All other traffic" }))),
      h("tbody", {}, c.buckets.map((b) => h("tr", {}, h("td", { class: "mono", text: ts(b.start) }), h("td", { class: "num", text: fmtN(b.flagged) }), h("td", { class: "num", text: fmtN(b.other) })))));
    $("chart-table").replaceChildren(tbl);
  }
  function roundTop(x, yTop, w, hgt, fill, round) {
    const r = round ? Math.min(4, w / 2, hgt) : 0;
    const d = `M${x},${yTop + hgt} L${x},${yTop + r} Q${x},${yTop} ${x + r},${yTop} L${x + w - r},${yTop} Q${x + w},${yTop} ${x + w},${yTop + r} L${x + w},${yTop + hgt} Z`;
    const p = s("path", { d }); p.style.fill = fill; return p;
  }
  $("btn-chart-table").addEventListener("click", (e) => {
    const t = $("chart-table"); t.hidden = !t.hidden;
    e.currentTarget.setAttribute("aria-pressed", String(!t.hidden));
    e.currentTarget.textContent = t.hidden ? "Show as table" : "Hide table";
  });

  // --------------------------------------------------------------- entities
  const byEntity = {};
  D.findings.forEach((f, idx) => {
    f._i = idx;
    (byEntity[f.entity] = byEntity[f.entity] || []).push(f);
    (f.related || []).forEach((r) => { if (r !== f.entity) (byEntity[r] = byEntity[r] || []).push(f); });
  });

  function spark(values) {
    const svg = s("svg", { class: "spark", viewBox: "0 0 140 28", "aria-hidden": "true" });
    if (!values || !values.length) return svg;
    const m = Math.max(...values, 1), bw = 140 / values.length;
    values.forEach((v, i) => { if (v) { const hh = Math.max(1.5, (v / m) * 26); svg.append(s("rect", { x: i * bw, y: 28 - hh, width: Math.max(1, bw - 1), height: hh, rx: 1 })); } });
    return svg;
  }

  function renderEntities() {
    const box = $("entities");
    const solo = ents.filter((e) => !e.cluster);
    const members = ents.filter((e) => e.cluster === "spray");
    const grouped = solo.slice();
    if (members.length) {
      grouped.push({ entity: `${members.length} IPs · distributed spray`, score: Math.max(...members.map((m) => m.score)),
        verdict: "Spray cluster: each IP tried only a few logins", detectors: ["AUTH002"], suppressed: [],
        events: members.reduce((a, m) => a + m.events, 0), users: members.reduce((a, m) => a + m.users, 0),
        timeline: [], first_seen: members[0].first_seen, last_seen: members[members.length - 1].last_seen,
        user_agents: [...new Set(members.flatMap((m) => m.user_agents))].slice(0, 4), group: members });
      grouped.sort((a, b) => b.score - a.score);
    }
    const list = state.showAllEnt ? grouped : grouped.slice(0, 25);
    if (!ents.length) { box.replaceChildren(h("div", { class: "empty", text: "No source triggered a detector." })); return; }
    box.replaceChildren(...list.map((e) => {
      const isOpen = state.open.has(e.entity);
      const meter = h("div", { class: "meter" }, (() => { const sp = h("span"); sp.style.width = e.score + "%"; sp.style.background = scoreColor(e.score); return sp; })());
      const btn = h("button", { class: "row-btn", "aria-expanded": String(isOpen), onclick: () => { isOpen ? state.open.delete(e.entity) : state.open.add(e.entity); renderEntities(); } },
        h("div", { class: "score" }, h("b", { text: e.score }), meter),
        h("div", { class: "who" }, h("div", { class: "ip", text: defang(e.entity) }), h("div", { class: "verdict " + verdictClass(e.score), text: e.verdict })),
        h("div", { class: "chips" }, e.detectors.map((d) => h("span", { class: "chip", text: d })), e.suppressed.map((d) => h("span", { class: "chip sup", title: "suppressed by allowlist", text: d }))),
        h("div", { class: "ent-meta" }, h("div", { text: fmtN(e.events) + " events" }), e.users ? h("div", { text: e.users + " accounts" }) : null),
        h("div", { class: "spark-cell" }, spark(e.timeline)));
      const node = h("div", { class: "ent" + (isOpen ? " open" : ""), role: "listitem" }, btn);
      if (isOpen) {
        const fs = (e.group ? (byEntity[e.group[0].entity] || []) : (byEntity[e.entity] || [])).slice().sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
        node.append(h("div", { class: "detail" },
          h("div", { class: "muted small", text: `First seen ${ts(e.first_seen)} · last seen ${ts(e.last_seen)}` }),
          e.group ? h("div", { class: "uas" }, h("span", { class: "muted small", text: "Members:" }), e.group.map((m) => h("span", { class: "chip", text: defang(m.entity) }))) : null,
          e.user_agents.length ? h("div", { class: "uas" }, h("span", { class: "muted small", text: "User agents:" }), e.user_agents.map((u) => h("span", { class: "chip", title: u, text: u.length > 70 ? u.slice(0, 70) + "…" : u }))) : null,
          fs.map(findingCard)));
      }
      return node;
    }));
    const more = $("btn-more-ent");
    more.hidden = grouped.length <= 25;
    more.textContent = state.showAllEnt ? "Show top 25" : `Show all ${grouped.length} sources`;
  }
  $("btn-more-ent").addEventListener("click", () => { state.showAllEnt = !state.showAllEnt; renderEntities(); });

  function evidenceTable(f) {
    if (!f.evidence || !f.evidence.length) return null;
    const rows = f.evidence.map((ev) => {
      let req = "";
      if (ev.kind === "http") req = `${ev.method} ${ev.host ? ev.host : ""}${ev.path}${ev.query ? "?" + ev.query : ""}`;
      else if (ev.kind === "signin") req = `sign-in${ev.app ? " · " + ev.app : ""}`;
      else if (ev.kind === "proxy") req = `→ ${defang(ev.dest)}`;
      else req = `${ev.operation || "audit"} ${ev.target || ""}`;
      const res = ev.status ? String(ev.status) : (ev.outcome || "");
      return h("tr", {},
        h("td", { class: "mono", text: ts(ev.ts) }), h("td", { class: "mono", text: defang(ev.src) }),
        h("td", { class: "mono req", text: req }), h("td", { class: "num", text: res }),
        h("td", { class: "mono", text: ev.user || "" }), h("td", { class: "ua", title: ev.ua || "", text: ev.ua || "" }),
        h("td", { class: "muted small", text: `${ev.file}:${ev.line}` }));
    });
    return h("details", { class: "ev" }, h("summary", { text: `Evidence sample (${f.evidence.length} of ${fmtN(f.count)})` }),
      h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Time (UTC)", "Source", "Request", "Result", "User", "User agent", "File:line"].map((t) => h("th", { text: t })))),
        h("tbody", {}, rows))));
  }

  function findingCard(f) {
    return h("div", { class: "f" + (f.suppressed ? " sup" : "") },
      h("div", { class: "f-top" },
        h("span", { class: "sev " + f.severity, text: f.severity }),
        h("span", { class: "f-title", text: f.title }),
        h("span", { class: "f-ent", text: defang(f.entity) }),
        f.suppressed ? h("span", { class: "chip", text: "suppressed: allowlist" }) : null),
      h("div", { class: "f-sum", text: f.summary }),
      h("div", { class: "f-tags" },
        h("span", { class: "chip", text: f.detector }),
        h("span", { text: "confidence " + f.confidence }),
        f.attack.length ? h("span", { text: "ATT&CK " + f.attack.join(", ") }) : null,
        h("span", { class: "ref", text: "Source: " + f.ref }),
        f.first_seen ? h("span", { text: `${ts(f.first_seen)} → ${shortTs(f.last_seen)}Z` }) : null),
      evidenceTable(f));
  }

  // --------------------------------------------------------------- findings
  const dets = [...new Set(D.findings.map((f) => f.detector))].sort();
  $("det-filter").append(...dets.map((d) => h("option", { value: d, text: d + " · " + ((D.detectors.find((x) => x.id === d) || {}).name || "") })));
  $("sev-chips").replaceChildren(...SEV.map((sv) => {
    const n = D.findings.filter((f) => f.severity === sv && !f.suppressed).length;
    return h("button", { class: "chip", "aria-pressed": "true", onclick: (e) => {
      state.sev.has(sv) ? state.sev.delete(sv) : state.sev.add(sv);
      e.currentTarget.setAttribute("aria-pressed", String(state.sev.has(sv))); renderFindings();
    } }, `${sv} ${n}`);
  }));
  $("det-filter").addEventListener("change", (e) => { state.det = e.target.value; state.findLimit = 100; renderFindings(); });
  $("search").addEventListener("input", (e) => { state.q = e.target.value.toLowerCase(); state.findLimit = 100; renderFindings(); });
  $("show-supp").addEventListener("change", (e) => { state.supp = e.target.checked; renderFindings(); });

  function matchesQ(f) {
    if (!state.q) return true;
    const hay = [f.entity, f.title, f.summary, f.detector, ...(f.evidence || []).map((e) => [e.src, e.user, e.path, e.ua, e.dest, e.target].join(" "))].join(" ").toLowerCase();
    return hay.includes(state.q);
  }
  state.findLimit = 100;
  function renderFindings() {
    const list = D.findings.filter((f) => state.sev.has(f.severity) && (!state.det || f.detector === state.det) && (state.supp || !f.suppressed) && matchesQ(f));
    const shown = list.slice(0, state.findLimit);
    const more = list.length > shown.length
      ? h("button", { class: "btn ghost small more", onclick: () => { state.findLimit += 100; renderFindings(); },
          text: `Show more (${(list.length - shown.length).toLocaleString()} not shown)` })
      : null;
    $("findings").replaceChildren(...(list.length ? shown.map(findingCard) : [h("div", { class: "empty", text: "No findings match these filters." })]), ...(more ? [more] : []));
  }

  // -------------------------------------------------------------- injection
  function renderInjection() {
    if (!D.injection) return;
    $("sec-inj").hidden = false;
    const flagged = D.injection.filter((d) => d.hits.length || d.error);
    const clean = D.injection.length - flagged.length;
    const box = $("injection");
    box.replaceChildren(
      ...flagged.map((d) => h("div", { class: "doc" },
        h("div", { class: "doc-top" },
          d.severity !== "none" ? h("span", { class: "sev " + d.severity, text: d.severity }) : null,
          h("span", { class: "doc-name", text: d.name }), h("span", { class: "chip", text: d.kind }),
          d.error ? h("span", { class: "muted small", text: d.error }) : null),
        d.hits.map((x) => h("div", { class: "hit" },
          h("div", {}, h("span", { class: "chip", text: x.check }), " ", h("b", { text: x.title }), " ", h("span", { class: "sev " + x.severity, text: x.severity })),
          h("div", { class: "ex", text: x.excerpt }), h("div", { class: "loc", text: x.location }))))),
      clean ? h("p", { class: "muted small", text: `${clean} more item${clean === 1 ? "" : "s"} scanned with nothing found.` }) : null);
  }

  // ------------------------------------------------------------ next steps
  const steps = [
    ["Preserve evidence before you change anything", "Export sign-in, audit, Graph/M365 and web logs for the window shown here. The FBI asks that evidence be kept before any irreversible change."],
    ["Corroborate before you block", "An indicator match alone is weak: cloud IPs get reassigned. Block when behavior findings agree, and prefer temporary blocks you review."],
    ["Treat successful logins after a spray as compromised", "Reset those accounts, revoke sessions and refresh tokens, and check MFA registration changes made after the success."],
    ["Rotate non-human credentials the source touched", "Service principals, app secrets and API tokens. Move to short-lived, task-scoped tokens. Do not delete app registrations as a first step - remove the added credentials after preserving logs."],
    ["Rate-limit login and high-impact APIs", "Per-account and per-tenant limits catch rotating-proxy sprays that per-IP lockouts miss. Return less error detail to unauthenticated callers."],
    ["Keep a human between AI tools and money", "AI assistants that read email, invoices or tickets should not move money, change records or settings without a person approving it."],
    ["Shrink what is exposed", "Inventory internet-facing apps and subdomains (the attacker already has your Certificate Transparency list), restrict admin and SCM/Kudu paths, disable basic auth."],
    ["Report it", "Contact your local FBI field office or file at ic3.gov. Include the indicators, user agents and timing from this report (the share-safe version is fine)."],
  ];
  $("steps").replaceChildren(...steps.map(([t, d]) => h("li", {}, h("b", { text: t }), h("span", { text: d }))));

  // ---------------------------------------------------------- bottom line
  function renderSummary() {
    const st = D.story;
    $("bottom").replaceChildren(...st.bottom_line.map((b) => h("li", { text: b })));
    const acts = $("actions");
    if (st.actions.length) {
      acts.replaceChildren(...st.actions.map((a) => h("li", {},
        h("span", { class: "when " + a.when, text: a.when === "now" ? "Now" : "Soon" }),
        h("div", {}, h("b", { text: a.title }), h("span", { class: "muted small", text: a.detail })))));
    } else {
      acts.replaceChildren(h("li", { class: "none" }, h("div", {}, h("b", { text: "Nothing urgent from these logs." }),
        h("span", { class: "muted small", text: "Keep the hardening guidance below in mind, and re-run SPOOR on new exports regularly." }))));
      document.querySelector("details.guidance").open = true;
    }
    const gapBox = $("gaps");
    const kids = [];
    if (st.proxy.rewritten) {
      kids.push(h("div", { class: "notice ok" }, h("b", { text: "Load balancer handled. " }),
        `${fmtN(st.proxy.rewritten)} requests came through ${st.proxy.proxies.map((p) => p.ip).join(", ")}; SPOOR used the real client address from the forwarded-for header.`));
    }
    st.proxy.warnings.forEach((w) => kids.push(h("div", { class: "notice warn" }, h("b", { text: "Check this: " }), w)));
    if (st.coverage.gaps.length) {
      kids.push(h("h3", { class: "gaps-h", text: "What SPOOR couldn't see" }),
        h("ul", { class: "gap-list" }, st.coverage.gaps.map((g) => h("li", {}, h("b", { text: g.title }), h("span", { class: "muted small", text: g.detail })))));
    }
    gapBox.replaceChildren(...kids);
  }

  // ------------------------------------------------------------- storylines
  const STAGE_CLASS = { "Initial access": "crit", "Persistence & privilege": "crit", "Credential access": "high", "Command & control": "high", "Staging": "high" };
  function renderStories() {
    const box = $("stories");
    const stories = D.story.stories;
    if (!stories.length) {
      box.replaceChildren(h("div", { class: "empty", text: "No source scored high enough (40+) to build a storyline." }));
      return;
    }
    box.replaceChildren(...stories.map((s, idx) => {
      const why = s.why;
      return h("article", { class: "story" },
        h("div", { class: "story-head" },
          h("div", { class: "story-score " + verdictClass(s.score), text: String(s.score) }),
          h("div", {}, h("div", { class: "story-ent", text: defang(s.entity) }), h("div", { class: "muted small", text: s.headline }))),
        h("div", { class: "stages" }, s.stages.map((st, i) => [i ? h("span", { class: "arrow", text: "→" }) : null,
          h("span", { class: "stage " + (STAGE_CLASS[st] || ""), text: st })])),
        h("ol", { class: "timeline" }, s.steps.map((x) => h("li", { class: "tl-" + x.severity },
          h("span", { class: "tl-time mono", text: shortTs(x.time) }),
          h("div", {}, h("div", {}, h("span", { class: "sev " + x.severity, text: x.severity }), " ", h("b", { text: x.title }), " ", h("span", { class: "muted small", text: "· " + x.stage })),
            h("div", { class: "muted small", text: x.detail }))))),
        h("details", { class: "why", open: idx === 0 ? true : null }, h("summary", { text: "Why this score" }),
          h("table", {}, h("tbody", {},
            why.rows.map((r) => h("tr", {}, h("td", { class: "mono", text: r.detector }), h("td", { text: r.title }), h("td", { class: "num", text: "+" + r.points }))),
            why.bonus ? h("tr", {}, h("td", {}), h("td", { text: "Three or more independent behaviors agree" }), h("td", { class: "num", text: "+" + why.bonus })) : null,
            h("tr", { class: "total" }, h("td", {}), h("td", { text: why.raw > 100 ? `Total (${why.raw}, capped at 100)` : "Total" }), h("td", { class: "num", text: String(s.score) }))))));
    }));
  }

  // ----------------------------------------------------------------- about
  const FIELD_LABELS = { src: "source IP", ua: "user agent", user: "user", path: "URL path", status: "status", host: "host", dest: "destination", xff: "forwarded-for", outcome: "outcome" };
  $("inputs").replaceChildren(h("div", { class: "table-wrap inputs" }, h("table", {},
    h("thead", {}, h("tr", {}, ["File", "Read as", "Events", "Time span (UTC)", "Fields found", "Notes"].map((t) => h("th", { text: t })))),
    h("tbody", {}, D.meta.files.map((f) => {
      const fields = Object.entries(f.fields || {}).filter(([, v]) => v >= 0.5).map(([k]) => FIELD_LABELS[k] || k);
      const notes = [...(f.warnings || [])];
      if (f.skipped) notes.push(`${fmtN(f.skipped)} records skipped`);
      if (f.outside_window) notes.push(`${fmtN(f.outside_window)} outside the time window`);
      if ((f.unmapped_columns || []).length) notes.push("Not used: " + f.unmapped_columns.slice(0, 8).join(", "));
      return h("tr", { class: f.error ? "bad" : "" },
        h("td", { class: "mono", text: f.name }), h("td", { text: f.format_label || f.format }),
        h("td", { class: "num", text: fmtN(f.events) }),
        h("td", { class: "mono small", text: f.first ? `${ts(f.first).slice(5, 16)} → ${ts(f.last).slice(5, 16)}` : "—" }),
        h("td", { class: "small", text: fields.join(", ") || "—" }),
        h("td", { class: "small" + (f.warnings && f.warnings.length ? " warn-text" : " muted"), text: notes.join(" · ") || "OK" }));
    })))));
  const sset = D.meta.settings || {};
  $("settings").replaceChildren(h("dl", { class: "kv" },
    h("dt", { text: "Sensitivity" }), h("dd", {}, h("b", { text: sset.sensitivity || "balanced" }), " ", h("span", { class: "muted small", text: sset.sensitivity_help || "" })),
    h("dt", { text: "Allowlist entries" }), h("dd", { text: String(sset.allowlisted || 0) }),
    h("dt", { text: "Trusted proxies" }), h("dd", { text: String(sset.trusted_proxies || 0) }),
    h("dt", { text: "Time window" }), h("dd", { text: (D.meta.window && (D.meta.window[0] || D.meta.window[1])) ? `${ts(D.meta.window[0]) || "start"} → ${ts(D.meta.window[1]) || "end"}` : "all events" }),
    Object.keys(sset.field_map || {}).length ? [h("dt", { text: "Field mapping" }), h("dd", { class: "mono small", text: Object.entries(sset.field_map).map(([k, v]) => `${k} = ${v}`).join(", ") })] : null));
  $("iocsets").replaceChildren(...(D.meta.ioc_sets.length ? D.meta.ioc_sets.map((x) => h("div", { class: "doc" },
    h("div", { class: "doc-top" }, h("span", { class: "doc-name", text: x.name }), h("span", { class: "chip", text: x.size + (x.size === 1 ? " indicator" : " indicators") })),
    h("div", { class: "muted small", text: x.caveat }))) : [h("p", { class: "muted small", text: "No indicator sets loaded. Behavior detectors ran without them." })]));
  $("detref").replaceChildren(h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", { text: "ID" }), h("th", { text: "Looks for" }), h("th", { text: "From" }))),
    h("tbody", {}, D.detectors.map((d) => h("tr", {}, h("td", { text: d.id }), h("td", { text: d.name + " - " + d.desc }), h("td", { class: "muted", text: d.ref })))))));
  $("privacy").textContent = `Generated ${ts(D.meta.generated)} by SPOOR ${D.meta.version} on this machine. SPOOR makes no network connections: nothing in these logs was uploaded anywhere. Behaviors are drawn from FBI FLASH-20261113-001 (13 Nov 2026) and IC3 PSA I-120526-PSA (5 Dec 2026). SPOOR detects; it does not block, scan or contact anything.`;

  // ----------------------------------------------------------------- export
  function download(name, type, text) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const csvCell = (v) => {
    let x = v === null || v === undefined ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(x)) x = "'" + x;            // spreadsheet formula-injection guard
    return '"' + x.replace(/"/g, '""') + '"';
  };
  function exportCsv() {
    const head = ["severity", "detector", "title", "entity", "confidence", "count", "first_seen", "last_seen", "suppressed", "attack", "source", "summary"];
    const lines = [head.join(",")].concat(D.findings.map((f) => [f.severity, f.detector, f.title, f.entity, f.confidence, f.count, f.first_seen, f.last_seen, f.suppressed, f.attack.join(" "), f.ref, f.summary].map(csvCell).join(",")));
    download(`spoor-findings-${D.meta.mode}.csv`, "text/csv", "\ufeff" + lines.join("\r\n"));
  }
  function exportJson() { download(`spoor-report-${D.meta.mode}.json`, "application/json", JSON.stringify(D, (k, v) => (k === "_i" ? undefined : v), 2)); }

  renderSummary(); renderChart(); renderStories(); renderEntities(); renderFindings(); renderInjection();
  if (D.injection) $("nav-inj").hidden = false;
  if (ents.length && ents[0].score >= 40) { state.open.add(ents[0].entity); renderEntities(); }
})();
