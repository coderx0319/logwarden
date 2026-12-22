"use strict";
// Everything is written with textContent. Log data is hostile and never becomes HTML.
const $ = (id) => document.getElementById(id);
let state = null, selected = null, drawnDetail = "";

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function table(target, headings, rows) {
  const head = el("tr");
  headings.forEach((h) => { const th = el("th", h); th.scope = "col"; head.append(th); });
  const body = rows.map((cells) => {
    const tr = el("tr");
    cells.forEach((c) => tr.append(el("td", c, String(c).length < 24 ? "num" : "")));
    return tr;
  });
  const thead = el("thead"), tbody = el("tbody");
  thead.append(head); tbody.append(...body);
  $(target).replaceChildren(thead, tbody);
}

function drawQueue() {
  const focused = document.activeElement?.dataset?.id;
  $("queue").replaceChildren(...state.alerts.map((a) => {
    const row = el("button", null, "alert");
    row.type = "button"; row.dataset.id = a.alert_id;
    row.setAttribute("aria-pressed", String(a.alert_id === selected));
    const status = a.status === "open" ? a.ts.slice(11, 16) : a.status;
    row.append(el("span", a.severity, `sev ${a.severity}`), el("span", a.title), el("span", status, "quiet"));
    row.addEventListener("click", () => { selected = a.alert_id; draw(); });
    return row;
  }));
  if (!state.alerts.length) $("queue").append(el("p", "No alerts yet. Replay in progress.", "alert"));
  if (focused) document.querySelector(`[data-id="${CSS.escape(focused)}"]`)?.focus();
}

function drawDetail() {
  const a = state.alerts.find((x) => x.alert_id === selected);
  if (!a) return;
  const key = a.alert_id + a.status;
  if (key === drawnDetail) return; // keep what the analyst is typing
  drawnDetail = key;
  const box = $("detail");
  box.replaceChildren(
    el("span", a.severity, `sev ${a.severity}`), el("h3", a.title), el("p", a.explanation),
    el("p", `${a.rule_id} · MITRE ${a.technique} · ${a.entity}`, "mono"),
    el("h3", `Recommendation: ${a.triage.verdict}`),
    ...(a.triage.summary === a.explanation ? [] : [el("p", a.triage.summary)]),
    el("p", `Source: ${a.triage.source}`, "quiet"));
  if (a.triage.tainted) box.append(el("p", "Injected text was found in the evidence and kept away from the AI.", "note"));
  a.triage.notes.forEach((n) => box.append(el("p", n, "note")));
  const list = el("ul");
  a.triage.actions.forEach((x) => list.append(el("li", x)));
  box.append(el("h3", "Suggested next steps"), list,
    el("h3", `Evidence (${a.evidence.length} ${a.evidence.length === 1 ? "event" : "events"})`), el("p", a.evidence.slice(0, 6).join("  "), "mono"));
  if (a.status !== "open") { box.append(el("p", `Closed by a person as ${a.status}.`)); return; }
  const label = el("label", "Reason for your decision"), input = el("input");
  input.id = "reason"; label.htmlFor = "reason"; input.maxLength = 500;
  const message = el("p", "", "quiet"); message.setAttribute("role", "alert");
  const buttons = el("div", null, "buttons");
  [["Confirm incident", "confirmed"], ["Dismiss alert", "dismissed"]].forEach(([text, status]) => {
    const b = el("button", text); b.type = "button";
    b.addEventListener("click", async () => {
      if (!input.value.trim()) { message.textContent = "Enter a reason first."; input.focus(); return; }
      const reply = await fetch("/api/decision", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-LogWarden-Token": state.token },
        body: JSON.stringify({ alert_id: a.alert_id, status, reason: input.value }),
      });
      if (reply.ok) refresh(); else message.textContent = "The decision was not saved. Try again.";
    });
    buttons.append(b);
  });
  box.append(label, input, buttons, message);
}

function draw() {
  const c = state.counts;
  $("status").textContent = (state.finished ? "Replay complete" : "Replaying events") + ` · Triage: ${state.model}`;
  const totals = [["events stored", c.events], ["alerts", c.alerts], ["awaiting a decision", c.open],
    ["audit trail", state.audit_ok ? "Intact" : "Tampered"]];
  $("totals").replaceChildren(...totals.map(([k, v]) => {
    const d = el("div"); d.append(el("dt", k), el("dd", typeof v === "number" ? v.toLocaleString("en-GB") : v)); return d;
  }));
  if (!selected && state.alerts.length) selected = state.alerts[0].alert_id;
  drawQueue(); drawDetail();
  const f = state.feed;
  $("feed").textContent = !f ? "Loading feed…" :
    `${f.live ? "Live feed" : "Offline snapshot"}: CISA KEV, released ${f.released.slice(0, 10)}, ` +
    `${f.size.toLocaleString("en-GB")} entries. Assets are examples; check versions before acting.`;
  table("kev", ["Priority", "Asset", "CVE", "Vulnerability", "Added", "Patch by", "EPSS"],
    state.exposures.map((e) => [e.priority, e.asset, e.cve, e.name, e.added,
      e.patch_by + (e.overdue ? " (overdue)" : ""), e.epss === null ? "n/a" : `${Math.round(e.epss * 100)}%`]));
  table("redteam", ["Defence", "Attempts", "AI hijacked", "Analyst shown a false “benign”"],
    state.red_team.map((r) => [r.defence, r.attempts, r.hijacked, r.misled]));
  table("events", ["Time", "Account", "Action", "Outcome", "Address", "Country"],
    state.recent.map((e) => [e.ts.slice(11, 19), e.actor, e.action, e.outcome, e.ip, e.country]));
}

async function refresh() {
  try {
    const reply = await fetch("/api/state");
    if (!reply.ok) throw new Error("bad reply");
    state = await reply.json(); draw();
  } catch { $("status").textContent = "Connection lost. Is LogWarden still running?"; }
}
refresh();
setInterval(refresh, 1500);
