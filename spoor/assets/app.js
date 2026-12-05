"use strict";
(function () {
  // All page data arrives as inert JSON and is written with textContent only.
  const S = JSON.parse(document.getElementById("state").textContent);
  const $ = (q, el) => (el || document).querySelector(q);
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v; else if (k === "text") el.textContent = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else el.setAttribute(k, String(v));
    }
    kids.flat(Infinity).forEach((c) => c !== null && c !== undefined && c !== false && el.append(typeof c === "string" ? document.createTextNode(c) : c));
    return el;
  }
  document.querySelectorAll(".csrf").forEach((i) => { i.value = S.csrf; });
  $("#ver").textContent = `v${S.version} · local agentic-attack hunter`;
  const isHelp = S.view === "help";
  $(isHelp ? "#view-help" : "#view-home").hidden = false;
  $(isHelp ? "#tab-help" : "#tab-home").classList.add("active");
  $(isHelp ? "#tab-help" : "#tab-home").setAttribute("aria-current", "page");

  // ================================================================= home
  if (!isHelp) {
    $("#limit").textContent = `Up to ${S.max_mb} MB per hunt in the browser. Bigger sets: use "spoor hunt" from the command line.`;
    if (S.error) { const e = $("#error"); e.textContent = S.error; e.hidden = false; }
    if (S.user_ioc_sets.length) { $("#saved-wrap").hidden = false; $("#saved-list").textContent = S.user_ioc_sets.join(", "); }
    $("#fields-hint").textContent = "Fields you can map: " + S.fields.join(", ");

    const sens = $("#sens");
    Object.entries(S.presets).forEach(([k, help]) => sens.append(
      h("label", { class: "seg-opt" }, h("input", { type: "radio", name: "sensitivity", value: k, checked: k === "balanced" ? true : null }),
        h("b", { text: k[0].toUpperCase() + k.slice(1) }), h("span", { text: help }))));

    const fmtSize = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : n > 1024 ? Math.round(n / 1024) + " KB" : n + " B";
    document.querySelectorAll(".zone").forEach((zone) => {
      const input = $("input[type=file]", zone), drop = $(".drop", zone), list = $(".files", zone);
      const multiple = input.hasAttribute("multiple");
      function render() {
        list.replaceChildren(...[...input.files].map((f, i) => h("li", {},
          h("span", { class: "n", title: f.name, text: f.name }),
          h("span", { class: "muted small", text: fmtSize(f.size) }),
          h("button", { type: "button", "aria-label": "Remove " + f.name, text: "×", onclick: () => {
            const dt = new DataTransfer(); [...input.files].forEach((x, j) => j !== i && dt.items.add(x)); input.files = dt.files; render();
          } }))));
        zone.classList.toggle("has", input.files.length > 0);
      }
      function add(files) {
        const dt = new DataTransfer();
        if (multiple) [...input.files].forEach((x) => dt.items.add(x));
        [...files].slice(0, multiple ? 500 : 1).forEach((x) => dt.items.add(x));
        input.files = dt.files; render();
      }
      drop.addEventListener("click", () => input.click());
      drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
      input.addEventListener("change", render);
      ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
      ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
      drop.addEventListener("drop", (e) => add(e.dataTransfer.files));
    });
    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("drop", (e) => e.preventDefault());

    $("#hunt").addEventListener("submit", (e) => {
      if (!$("#logs").files.length && !$("#content").files.length) { e.preventDefault(); const er = $("#error"); er.textContent = "Add log files to hunt through, or content to scan for prompt injection (or both)."; er.hidden = false; er.scrollIntoView({ behavior: "smooth", block: "center" }); return; }
      $("#busy").hidden = false;
    });
    document.querySelectorAll("form[action='/demo']").forEach((f) => f.addEventListener("submit", () => { $("#busy").hidden = false; }));
    $("#clear-form").addEventListener("submit", (e) => { if (!confirm("Delete every report from this session? Files you already downloaded are not affected.")) e.preventDefault(); });

    const vc = (s) => s >= 70 ? "v-crit" : s >= 40 ? "v-high" : s >= 15 ? "v-med" : "v-low";
    const runs = $("#runs");
    if (!S.runs.length) runs.replaceChildren(h("p", { class: "muted small", text: "Nothing yet. Reports are kept in memory only." }));
    else runs.replaceChildren(...S.runs.map((r) => {
      const id = encodeURIComponent(r.id);
      const menu = (mode) => h("div", { class: "dd-list" }, S.formats.map((f) =>
        h("a", { class: "dd-item", href: `/export/${id}/${f.id}?mode=${mode}`, title: f.desc }, h("b", { text: f.label }), h("span", { text: f.desc }))));
      return h("div", { class: "run" },
        h("div", { class: "run-top" }, h("span", { class: "run-title", title: r.title, text: r.title }), h("span", { class: "muted small", text: r.created })),
        h("div", { class: "small" }, h("span", { class: "run-score " + vc(r.score), text: String(r.score) }), " ", h("span", { class: vc(r.score), text: r.verdict }), h("span", { class: "muted", text: ` · ${r.events.toLocaleString()} events` })),
        h("div", { class: "run-links" },
          h("a", { class: "btn small", href: `/report/${id}`, text: "Open report" }),
          r.has_share ? h("a", { class: "btn small ghost", href: `/report/${id}?mode=share`, text: "Share-safe view" }) : null),
        h("div", { class: "run-links" },
          h("details", { class: "dd" }, h("summary", { class: "btn small ghost", text: "Export ▾" }), menu("full")),
          r.has_share ? h("details", { class: "dd" }, h("summary", { class: "btn small ghost", text: "Export share-safe ▾" }), menu("share")) : null));
    }));
    document.addEventListener("click", (e) => document.querySelectorAll("details.dd[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; }));
  }

  // ================================================================= help
  if (isHelp && S.guides) {
    const G = S.guides;
    const copyBtn = (text) => h("button", { type: "button", class: "copy", "aria-label": "Copy command", text: "Copy", onclick: (e) => {
      navigator.clipboard && navigator.clipboard.writeText(text).then(() => { e.target.textContent = "Copied"; setTimeout(() => { e.target.textContent = "Copy"; }, 1400); });
    } });
    const code = (text) => h("div", { class: "code" }, h("code", { text }), copyBtn(text));
    $("#qs").replaceChildren(...G.quickstart.map((q) => h("li", {}, h("b", { text: q.title }), h("p", { class: "muted small", text: q.detail }), q.cli ? code(q.cli) : null)));
    $("#src-list").replaceChildren(...G.sources.map((s) => h("details", { class: "acc-item", id: "src-" + s.id },
      h("summary", {}, h("b", { text: s.name }), h("span", { class: "muted small", text: s.why })),
      h("ol", {}, s.steps.map((x) => h("li", { text: x }))), s.notes ? h("p", { class: "note small", text: s.notes }) : null)));
    $("#fmt-list").replaceChildren(...S.formats.map((f) => h("div", {}, h("b", { text: f.label }), h("p", { class: "muted small", text: f.desc }))));
    const cli = [
      ["Web app on this computer", "spoor serve"],
      ["Hunt a folder, open the report", "spoor hunt ./logs --open"],
      ["Every export at once", "spoor hunt ./logs --formats all -o reports/"],
      ["Share-safe PDF + STIX for partners", "spoor hunt ./logs --share-safe --formats pdf,stix"],
      ["Last 7 days only, thorough", "spoor hunt ./logs --since 2026-11-28 --sensitivity thorough"],
      ["Behind a load balancer", "spoor hunt ./logs --trusted-proxy 10.0.0.0/8"],
      ["Unusual column names", "spoor hunt export.csv --map \"src=Client Address\" --map \"ts=When\""],
      ["Check how a file will be read", "spoor inspect export.csv"],
      ["Create a settings file", "spoor init"],
      ["Import FBI indicators", "spoor iocs import PSA261205.html"],
      ["Scan content only", "spoor scan ./mail-export"],
      ["SIEM hunt pack (Sigma / KQL / SPL)", "spoor rules -o hunt-pack"],
      ["Where to find a log", "spoor guide entra"],
    ];
    $("#cli-list").replaceChildren(...cli.map(([d, c]) => h("div", { class: "cli-row" }, h("span", { class: "muted small", text: d }), code(c))));
    $("#faq-list").replaceChildren(...G.faq.map((f) => h("details", { class: "acc-item" }, h("summary", {}, h("b", { text: f.q })), h("p", { class: "small", text: f.a }))));
    $("#gloss").replaceChildren(...G.glossary.map((g) => [h("dt", { text: g.term }), h("dd", { class: "muted small", text: g.def })]).flat());
    if (location.hash) { const t = document.getElementById(location.hash.slice(1)); if (t) { if (t.tagName === "DETAILS") t.open = true; t.scrollIntoView(); } }
  }
})();
