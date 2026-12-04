"use strict";
const $ = (id) => document.getElementById(id);
const msg = (t) => { $("msg").textContent = t; };
const cell = (tr, text, cls, nowrap = true) => { const td = document.createElement("td"); td.textContent = text == null ? "-" : String(text); const classes = [cls, nowrap ? "nw" : ""].filter(Boolean).join(" "); if (classes) td.className = classes; tr.appendChild(td); return td; };

async function getJSON(url, opts) {
  const r = await fetch(url, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
  return data;
}

async function load() {
  const p = await getJSON("/api/policy");
  $("pname").textContent = p.name ? "· " + p.name : "";
  drawRules(p.rules);
  drawAnalysis(await getJSON("/api/analysis"));
}

function drawRules(rules) {
  const body = $("rules"); body.replaceChildren();
  rules.forEach((r, i) => {
    const tr = document.createElement("tr");
    if (!r.enabled) tr.style.opacity = "0.6";
    cell(tr, i + 1);
    cell(tr, r.id + " " + r.action + (r.enabled ? "" : " (disabled)"), r.action);
    cell(tr, r.proto); cell(tr, r.src); cell(tr, r.dst); cell(tr, r.dport); cell(tr, r.comment, "", false);
    body.appendChild(tr);
  });
}

function drawAnalysis(a) {
  const c = $("counts"); c.replaceChildren();
  for (const [sev, n] of Object.entries(a.counts)) {
    const s = document.createElement("span"); s.className = "sev sev-" + sev; s.textContent = sev + ": " + n; c.appendChild(s);
  }
  const body = $("findings"); body.replaceChildren();
  if (a.findings.length === 0) { const tr = document.createElement("tr"); cell(tr, "No findings."); tr.firstChild.colSpan = 4; body.appendChild(tr); }
  a.findings.forEach((f) => {
    const tr = document.createElement("tr");
    cell(tr, f.id);
    cell(tr, f.severity, "sev sev-" + f.severity);
    cell(tr, f.rules.join(", ") || "policy", "", false);
    const td = cell(tr, f.message, "", false);
    const rec = document.createElement("div"); rec.className = "legend"; rec.textContent = "Check: " + f.recommendation;
    td.appendChild(rec);
    body.appendChild(tr);
  });
}

async function importBody(body) {
  const data = await getJSON("/api/policy/import", { method: "POST", headers: { "Content-Type": "application/json" }, body });
  msg("Imported " + data.imported_rules + " rules.");
  await load();
}

$("sample").addEventListener("click", async () => {
  try { const s = await getJSON("/api/sample"); await importBody(JSON.stringify(s)); }
  catch (e) { msg("Could not load example: " + e.message); }
});

$("import").addEventListener("click", async () => {
  const f = $("file").files[0];
  if (!f) { msg("Choose a JSON file first."); return; }
  if (f.size > 512 * 1024) { msg("File is larger than 512 KB."); return; }
  try { await importBody(await f.text()); }
  catch (e) { msg("Import rejected: " + e.message); }
});

$("check").addEventListener("click", async () => {
  const dport = $("dport").value;
  const payload = { proto: $("proto").value, src: $("src").value.trim(), dst: $("dst").value.trim(), dport: dport === "" ? null : Number(dport) };
  if (payload.proto !== "icmp" && payload.dport == null) { $("result").textContent = "TCP and UDP need a port."; return; }
  try {
    const r = await getJSON("/api/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const out = r.implicit ? "DENY (no rule matched: implicit default)" : r.decision.toUpperCase() + " by " + r.rule;
    $("result").textContent = out;
    $("result").className = r.decision === "allow" ? "allow" : "deny";
  } catch (e) { $("result").textContent = "Check refused: " + e.message; $("result").className = ""; }
});

load().catch(() => msg("Could not load policy."));
