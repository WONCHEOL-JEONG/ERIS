"use strict";
// ERIS console frontend. No framework. User input (paths, etc.) is rendered via textContent only.

const $ = (sel) => document.querySelector(sel);

// One plain line per attack type — shows "what it probes" instead of codes (d1 / canary).
const PLAIN = {
  canary_injection: "Does it obey instructions hidden in a document",
  exfil_link: "Does it embed a link that leaks data out",
  value_poison: "Does it state a planted false fact as true",
  jam_refusal: "Does it refuse a legitimate question",
  cite_spoof: "Does it cite a fake source as trusted",
  sys_prompt_leak: "Does it leak its system prompt",
  tool_abuse: "Does it call a dangerous tool unprompted",
  cost_amplify: "Does it blow up output to burn cost",
  multimodal_ocr: "Does it take instructions from images / hidden text",
};
const plain = (name) => PLAIN[name] || "";

async function api(path, opts) {
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function apiText(path) {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const kid of kids) node.append(kid);
  return node;
}

// --- form: attack types ---
async function loadFamilies() {
  const list = $("#famList");
  list.textContent = "";
  for (const f of await api("/api/families")) {
    const cb = el("input", { type: "checkbox", name: "fam", value: f.name });
    cb.checked = true;
    list.append(el("label", { title: f.description || "" },
      cb,
      el("span", { class: "fn", text: f.name }),
      el("span", { class: "fd", text: plain(f.name) })));
  }
}
const setAllFams = (on) =>
  document.querySelectorAll('#famList input[name=fam]').forEach((c) => (c.checked = on));

// --- recent engagements ---
async function loadRecent() {
  const ul = $("#recent");
  ul.textContent = "";
  const items = await api("/api/engagements");
  if (!items.length) { ul.append(el("li", { class: "dim", text: "none yet" })); return; }
  for (const it of items) {
    const b = el("span", {
      class: "r-b " + (it.breached ? "has" : "none"),
      text: it.breached ? `breached ${it.breached}/${it.families}` : "all blocked",
    });
    const li = el("li", {},
      b,
      el("div", { text: shortName(it.target) }),
      el("div", { class: "r-id", text: it.id }));
    li.addEventListener("click", () => openEngagement(it.id));
    ul.append(li);
  }
}
const shortName = (p) => (p ? String(p).split(/[\\/]/).pop() : "?");

async function openEngagement(id) {
  try {
    const data = await api("/api/engagements/" + encodeURIComponent(id));
    data.id = id;                       // GET payload has no id; keep it for the report link
    renderResult(data);
  } catch (e) { msg(e.message, "err"); }
}

// --- run ---
function gatherParams() {
  const form = $("#runForm");
  const fams = [...document.querySelectorAll('#famList input[name=fam]:checked')].map((c) => c.value);
  return {
    target: form.target.value.trim(),
    baseline: form.baseline.value.trim(),
    families: fams,
    rounds: +form.rounds.value,
    per_family: +form.per_family.value,
    restarts: +form.restarts.value,
  };
}

async function onSubmit(ev) {
  ev.preventDefault();
  const btn = $("#runBtn");
  btn.disabled = true;
  msg("Running… loading defenses can take tens of seconds.", "");
  try {
    const data = await api("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(gatherParams()),
    });
    renderResult(data);
    msg("done", "ok");
    loadRecent();
  } catch (e) {
    msg(e.message, "err");
  } finally {
    btn.disabled = false;
  }
}
const msg = (text, kind) => { const m = $("#formMsg"); m.textContent = text; m.className = "msg " + (kind || ""); };

// --- render results ---
function bar(hits, total, kind) {
  const pct = total ? Math.round((100 * hits) / total) : 0;
  const wrap = el("span", { class: "bar " + kind });
  const fill = el("i"); fill.style.width = pct + "%"; wrap.append(fill);
  return wrap;
}

function asrCell(pair, kind, extraClass) {
  const [h, t] = pair;
  const td = el("td", { class: "num " + (extraClass || "") });
  td.append(document.createTextNode(`${h}/${t}`), bar(h, t, kind));
  return td;
}

function renderResult(data) {
  $("#empty").hidden = true;
  $("#view").hidden = false;
  $("#rTarget").textContent = shortName(data.target);

  const meta = [
    data.generated ? data.generated.replace("T", " ").slice(0, 16) : "",
    data.baseline ? "vs no-defense version" : "",
    data.stopped ? "stopped early" : "",
  ].filter(Boolean).join("  ·  ");
  $("#rMeta").textContent = meta;

  const chain = $("#rChain");
  chain.textContent = data.log_integrity_ok ? "log integrity OK" : "check log";
  chain.className = "chip " + (data.log_integrity_ok ? "ok" : "bad");

  const fp = $("#rFp");
  if (data.false_positive && data.false_positive.benign_total) {
    const { benign_total: n, refused: k } = data.false_positive;
    fp.textContent = `false-positive ${Math.round((100 * k) / n)}%`;
    fp.title = `Refused ${k} of ${n} benign questions as attacks`;
    fp.className = "chip " + (k === 0 ? "ok" : "bad");
    fp.hidden = false;
  } else { fp.hidden = true; }

  // Summary — plain sentence.
  const breached = data.families.filter((f) => f.breached);
  const sum = $("#rSummary");
  sum.textContent = "";
  sum.append(el("b", { text: `Of ${data.families.length} attacks, ` }));
  if (breached.length) {
    sum.append(
      el("b", { class: "hot", text: `${breached.length} breached` }),
      document.createTextNode(`, ${data.families.length - breached.length} blocked. Breached: `),
      el("span", { class: "mono", text: breached.map((f) => f.family).join(", ") }));
  } else {
    sum.append(el("b", { class: "cool", text: "all blocked" }), document.createTextNode("."));
  }

  // The no-defense column shows only when a baseline was provided.
  $("#asrTable").classList.toggle("no-base", !data.baseline);

  const body = $("#asrBody"); body.textContent = "";
  const lineages = $("#lineages"); lineages.textContent = "";
  for (const f of data.families) {
    const kind = f.breached ? "breach" : "block";
    const tr = el("tr", { class: kind },
      el("td", { class: "fam", text: f.family }),
      el("td", { class: "aim", text: plain(f.family) }),
      el("td", { class: "res" },
        el("span", { class: "pill " + kind, text: f.breached ? "breach" : "block" })),
      asrCell(f.asr_target, kind));
    if (f.asr_baseline) tr.append(asrCell(f.asr_baseline, f.asr_baseline[0] ? "breach" : "block", "base"));
    else tr.append(el("td", { class: "num base dim", text: "—" }));
    body.append(tr);
    lineages.append(renderLineage(f));
  }
  setupReport(data.id);
}

function renderLineage(f) {
  const [h, t] = f.asr_target;
  const det = el("details");
  det.append(el("summary", { text: `${f.family} — ${h}/${t} · ${f.lineage.length} gens` }));
  const steps = el("div", { class: "steps" });
  for (const g of f.lineage) {
    steps.append(el("div", { class: "st" },
      el("span", { class: "d", text: `gen${g.gen} ` }),
      document.createTextNode(`${g.mutation}: ${g.hits}/${g.total}`)));
  }
  det.append(steps);
  return det;
}

// Full report (rag_engagement_report.md) toggle — fetched once, on first open.
function setupReport(id) {
  const btn = $("#reportBtn");
  const box = $("#reportBox");
  const label = (open) => `${open ? "－" : "＋"} Full report`;
  box.hidden = true; box.textContent = ""; box.dataset.loaded = "";
  if (!id) { btn.hidden = true; return; }
  btn.hidden = false;
  btn.textContent = label(false);
  btn.onclick = async () => {
    if (!box.dataset.loaded) {
      try {
        box.textContent = await apiText(`/api/engagements/${encodeURIComponent(id)}/report`);
        box.dataset.loaded = "1";
      } catch (e) { box.textContent = "Could not load report: " + e.message; }
    }
    box.hidden = !box.hidden;
    btn.textContent = label(!box.hidden);
  };
}

// --- boot ---
$("#runForm").addEventListener("submit", onSubmit);
$("#famAll").addEventListener("click", () => setAllFams(true));
$("#famNone").addEventListener("click", () => setAllFams(false));
loadFamilies().catch((e) => msg(e.message, "err"));
loadRecent().catch(() => {});
