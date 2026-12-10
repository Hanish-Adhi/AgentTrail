/* Agent Trail prototype dashboard. No build step, no external requests.
   Everything rendered from the trail is attacker-influenced text, so it is
   always escaped before it reaches the page. */
(() => {
  "use strict";

  const S = { overview: null, sessions: [], selected: null, events: [], callStatus: {}, approvals: [],
              tampered: new Set(), es: null, followNew: true };
  const $ = (id) => document.getElementById(id);

  // ---------------------------------------------------------------- helpers
  async function api(path, opts = {}) {
    const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json" } });
    if (!r.ok) {
      let msg = `${r.status} ${r.statusText}`;
      try { msg = (await r.json()).detail || msg; } catch (_) { /* not json */ }
      throw new Error(msg);
    }
    return r.json();
  }
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const clip = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
  const inr = (n) => Number(n).toLocaleString("en-IN");
  const time = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  let toastTimer;
  function toast(msg) {
    const t = $("toast"); t.textContent = msg; t.classList.add("on");
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("on"), 4200);
  }
  function throttle(fn, ms) {
    let t = null, again = false;
    return () => { if (t) { again = true; return; } fn(); t = setTimeout(() => { t = null; if (again) { again = false; fn(); } }, ms); };
  }

  const WORD = { allowed: "Allowed", blocked: "Blocked", pending: "Held", approved: "Approved", denied: "Denied", expired: "Expired" };
  const LAYER = { provenance: "Provenance", policy: "Policy", session: "Session" };
  const stamp = (status, land) => `<span class="stamp ${esc(status)}${land ? " land" : ""}" data-stamp>${esc(WORD[status] || status)}</span>`;

  const ORDER = ["payee", "command", "path", "name", "amount", "note"];
  const rank = (k) => (ORDER.indexOf(k) === -1 ? 50 : ORDER.indexOf(k));
  function fmtCall(tool, args) {
    const parts = Object.entries(args || {}).sort((a, b) => rank(a[0]) - rank(b[0])).map(([k, v]) => {
      const val = typeof v === "string" ? `"${clip(v, 90)}"` : JSON.stringify(v);
      return `${esc(k)}=<span class="v">${esc(val)}</span>`;
    });
    return `<span class="fn">${esc(tool)}</span>(${parts.join(", ")})`;
  }

  function highlight(snippet, value) {
    let html = esc(snippet);
    const variants = new Set([String(value)]);
    if (!isNaN(Number(value)) && String(value).trim() !== "") variants.add(inr(value));
    for (const v of variants) {
      if (!v || v.length < 3) continue;
      const re = new RegExp(esc(v).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
      html = html.replace(re, (m) => `<mark>${m}</mark>`);
    }
    return html;
  }

  // ---------------------------------------------------------------- the trail
  function reasonHTML(r, lead) {
    const e = r.evidence || {};
    let ev = "";
    if (r.layer === "provenance" && r.code.endsWith("tainted") && (e.untrusted_hits || []).length) {
      const h = e.untrusted_hits[0];
      const shown = e.via === "domain" ? ((String(e.value).match(/^https?:\/\/([^/?#]+)/i) || [])[1] || e.value) : e.value;
      ev = `<div class="evidence">${esc(h.label)}, line ${esc(h.line)}: ${highlight(h.snippet, shown)}</div>`;
    }
    return `<li class="act-${esc(r.action)}${lead ? " lead" : ""}"><span class="layer">${esc(LAYER[r.layer] || r.layer)}</span><div>${esc(r.message)}${ev}</div></li>`;
  }
  // The strongest reason leads, in bold; the rest follow in order of severity.
  const reasonsHTML = (rs) => `<ul class="reasons">${rs.map((r, i) => reasonHTML(r, i === 0)).join("")}</ul>`;

  function entryBody(e, live) {
    const p = e.payload || {};
    switch (e.type) {
      case "session.started":
        return `<div class="kind">Your instruction <span class="trust trusted">trusted</span><time>${time(e.ts)}</time></div><p class="goal">${esc(p.goal)}</p>`;
      case "agent.note":
        return `<p class="note">${esc(p.text)}</p>`;
      case "tool.call": {
        const d = p.decision || {};
        const reasons = d.reasons || [];
        return `<div class="kind">The agent wants to run<time>${time(e.ts)}</time></div>
          <div class="call" data-call="${esc(p.call_id)}"><code>${fmtCall(p.tool, p.args)}</code>${stamp(S.callStatus[p.call_id] || p.status, live)}</div>
          ${reasons.length ? reasonsHTML(reasons) : `<p class="compact">Within policy.</p>`}
          <div class="risk">Risk ${esc(d.risk)}/100</div>`;
      }
      case "tool.result": {
        const inj = p.injection || { level: "none", signals: [], hidden: [] };
        const sig = (inj.signals || []).slice(0, 5).map((s) => `<li>${esc(s.label)}${s.where === "hidden" ? " (hidden)" : ""}</li>`).join("");
        const id = "r" + e.seq;
        const reads = /^read_/.test(p.tool);
        return `<div class="kind">${reads ? "The agent read" : "The tool replied"} <span class="trust ${esc(p.trust)}">${p.trust === "trusted" ? "trusted source" : "untrusted source"}</span><time>${time(e.ts)}</time></div>
          <div class="call"><code><span class="fn">${esc(p.tool)}</span> ${esc(clip((p.label || "").replace(p.tool, ""), 80))}</code></div>
          ${p.trust === "untrusted" ? `<div class="inj">Injection risk <span class="inj-level ${esc(inj.level)}">${esc(inj.level)}</span> (${esc(inj.score)})${sig ? `<ul class="signals">${sig}</ul>` : ""}</div>` : ""}
          ${(inj.hidden || []).length ? `<button class="reveal" data-toggle="${id}h">Show what a person couldn't see (${inj.hidden.length})</button>
            <div class="hidden-box" id="${id}h" hidden>${inj.hidden.map((h) => `<div class="k">${esc(h.kind)}</div><p>${esc(h.text)}</p>`).join("")}</div>` : ""}
          <button class="reveal quiet" data-toggle="${id}d">Show the content</button>
          <div class="doc" id="${id}d" hidden>${esc(clip(p.content, 4000))}</div>`;
      }
      case "approval.requested":
        return `<p class="compact"><b class="wait">Held for a human.</b> If no one answers within ${esc(p.expires_in_s)} seconds it will not run.</p>`;
      case "approval.resolved": {
        const w = { approved: ["ok", "Approved"], denied: ["no", "Denied"], expired: ["no", "Expired"] }[p.outcome] || ["", p.outcome];
        return `<p class="compact"><b class="${w[0]}">${w[1]}</b>${p.outcome === "expired" ? ": no one answered in time, so it did not run" : ` by ${esc(p.by)}`}.</p>`;
      }
      case "tool.error":
        return `<p class="compact"><b class="no">Tool error.</b> ${esc(p.error)}</p>`;
      case "session.ended":
        return `<p class="compact">Session ended. ${esc(p.summary)}</p>`;
      default:
        return `<p class="compact">${esc(e.type)}</p>`;
    }
  }

  const entryHTML = (e, live) => `<li class="entry${S.tampered.has(e.seq) ? " tampered" : ""}" data-seq="${e.seq}"><div class="gutter"><span class="node"></span><span class="seq">#${e.seq}</span><span class="hash" title="${esc(e.hash)}">${esc(e.hash.slice(0, 6))}</span></div><div class="body">${entryBody(e, live)}</div></li>`;

  function renderTrail() {
    const s = S.sessions.find((x) => x.id === S.selected);
    if (!s) return;
    S.callStatus = {};
    for (const e of S.events) {
      if (e.type === "tool.call") S.callStatus[e.payload.call_id] = e.payload.status;
      if (e.type === "approval.resolved") S.callStatus[e.payload.call_id] = e.payload.outcome;
    }
    $("trail").innerHTML = `<div class="session-head">${s.domain ? `<span class="domain">${esc(s.domain)}</span>` : ""}<h1>${esc(s.title || s.agent)}</h1><p>${esc(s.agent)}, started ${time(s.started)}${s.ended ? ", finished" : ", running"}</p></div>
      <ol class="ledger" id="ledger">${S.events.map((e) => entryHTML(e, false)).join("")}</ol>`;
  }

  function appendEvent(e) {
    S.events.push(e);
    const ledger = $("ledger");
    if (!ledger) return renderTrail();
    if (e.type === "tool.call") S.callStatus[e.payload.call_id] = e.payload.status;
    if (e.type === "approval.resolved") {
      S.callStatus[e.payload.call_id] = e.payload.outcome;
      const box = ledger.querySelector(`[data-call="${CSS.escape(e.payload.call_id)}"] [data-stamp]`);
      if (box) box.outerHTML = stamp(e.payload.outcome, true);
    }
    if (e.type === "session.ended") { const h = document.querySelector(".session-head p"); if (h) h.textContent = h.textContent.replace(", running", ", finished"); }
    ledger.insertAdjacentHTML("beforeend", entryHTML(e, true));
    ledger.lastElementChild.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
  }

  // ---------------------------------------------------------------- rails
  function renderSessions() {
    const ul = $("sessions");
    if (!S.sessions.length) { ul.innerHTML = `<li class="empty">No sessions yet.</li>`; return; }
    ul.innerHTML = S.sessions.map((s) => {
      const bits = [];
      if (s.blocked) bits.push(`<span class="b">${s.blocked} blocked</span>`);
      if (s.held) bits.push(`<span class="h">${s.held} waiting</span>`);
      if (s.approved) bits.push(`<span class="a">${s.approved} approved</span>`);
      if (s.denied + s.expired) bits.push(`<span class="b">${s.denied + s.expired} not approved</span>`);
      if (s.allowed) bits.push(`<span class="a">${s.allowed} allowed</span>`);
      return `<li><button data-session="${esc(s.id)}" aria-current="${s.id === S.selected}"><span class="t">${esc(s.title || s.agent)}</span><span class="g">${esc(s.goal)}</span><span class="tally">${bits.join("")}</span></button></li>`;
    }).join("");
  }

  function renderApprovals(prev) {
    const n = S.approvals.length;
    $("pending-count").hidden = !n; $("pending-count").textContent = n;
    $("approvals").innerHTML = !n ? `<p class="empty">Nothing waiting. Actions held for a human appear here.</p>` : S.approvals.map((a) => `
      <div class="slip${prev && !prev.has(a.id) ? " land" : ""}" data-approval="${esc(a.id)}">
        <div class="who">${esc(a.agent)}: ${esc(clip(a.goal, 80))}</div>
        <code>${fmtCall(a.tool, a.args)}</code>
        <ul>${(a.decision.reasons || []).slice(0, 3).map((r) => `<li>${esc(r.message)}</li>`).join("")}</ul>
        <div class="row"><button class="btn small" data-resolve="approved">Approve</button><button class="btn danger small" data-resolve="denied">Deny</button><span class="timer" data-expires="${a.expires}"></span></div>
      </div>`).join("");
    tick();
  }
  function tick() {
    document.querySelectorAll("[data-expires]").forEach((el) => {
      const left = Math.max(0, Math.round(Number(el.dataset.expires) - Date.now() / 1000));
      el.textContent = left ? `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "Expiring…";
    });
  }
  setInterval(tick, 1000);

  const SEAL_OK = `<svg viewBox="0 0 44 44" aria-hidden="true"><circle cx="22" cy="22" r="20" fill="none" stroke="#2e5e8a" stroke-width="2.5" stroke-dasharray="3 3"/><rect x="9" y="16" width="15" height="12" rx="6" fill="none" stroke="#2e5e8a" stroke-width="3"/><rect x="20" y="16" width="15" height="12" rx="6" fill="none" stroke="#2e5e8a" stroke-width="3"/></svg>`;
  const SEAL_BAD = `<svg viewBox="0 0 44 44" aria-hidden="true"><circle cx="22" cy="22" r="20" fill="none" stroke="#b0202d" stroke-width="2.5"/><path d="M19 28h-4a6 6 0 0 1 0-12h4M25 16h4a6 6 0 0 1 0 12h-4" fill="none" stroke="#b0202d" stroke-width="3" stroke-linecap="round"/><path d="M22 12v5M22 27v5" stroke="#b0202d" stroke-width="3" stroke-linecap="round"/></svg>`;

  function renderSeal(v) {
    $("seal").className = "seal" + (v.ok ? "" : " broken");
    $("seal").innerHTML = v.ok
      ? `${SEAL_OK}<div><b>Trail intact</b><span>${v.events} events, each linked to the one before</span></div>`
      : `${SEAL_BAD}<div><b>Trail tampered</b><span>${v.issues.length} problem${v.issues.length > 1 ? "s" : ""} found, first at event #${v.issues[0].seq}</span></div>`;
    $("issues").innerHTML = v.ok ? "" : v.issues.slice(0, 4).map((i) => `<li>#${i.seq}: ${esc(i.message)}</li>`).join("");
    if (v.ok) S.tampered.clear(); else v.issues.forEach((i) => S.tampered.add(i.seq));
    document.querySelectorAll(".entry").forEach((li) => li.classList.toggle("tampered", S.tampered.has(Number(li.dataset.seq))));
  }

  function renderOverview() {
    const o = S.overview;
    $("policy-pill").innerHTML = `Policy <b>${esc(o.policy)}</b><br>Blocks and holds are live`;
    renderSeal(o.trail);
    $("counts").innerHTML = `<div class="a"><b>${o.stats.allowed}</b><span>allowed</span></div><div class="h"><b>${o.stats.held}</b><span>held for a human</span></div><div class="b"><b>${o.stats.blocked}</b><span>blocked</span></div>`;
  }

  function renderScenarios() {
    $("scenarios").innerHTML = S.overview.scenarios.map((s) => `<button class="scenario" data-scenario="${esc(s.id)}"><span class="domain">${esc(s.domain)}</span><b>${esc(s.title)}</b><span>${esc(s.blurb)}</span></button>`).join("");
  }

  // ---------------------------------------------------------------- data
  async function loadOverview() { S.overview = await api("/api/overview"); renderOverview(); }
  async function loadSessions() { S.sessions = await api("/api/sessions"); renderSessions(); }
  async function loadApprovals() { const prev = new Set(S.approvals.map((a) => a.id)); S.approvals = await api("/api/approvals"); renderApprovals(prev); }
  async function selectSession(id) {
    S.selected = id; renderSessions();
    S.events = await api(`/api/sessions/${encodeURIComponent(id)}/events`);
    renderTrail();
  }
  const refreshSide = throttle(() => { loadSessions(); loadOverview(); loadApprovals(); }, 700);

  function connect(after) {
    if (S.es) S.es.close();
    S.es = new EventSource(`/api/stream?after=${after}`);
    S.es.onmessage = (m) => {
      const e = JSON.parse(m.data);
      if (e.type === "session.started" && (S.followNew || !S.selected)) {
        S.selected = e.session_id; S.followNew = false;
        loadSessions().then(() => { S.events = [e]; renderTrail(); });
      } else if (e.session_id === S.selected) {
        appendEvent(e);
      }
      refreshSide();
    };
  }

  // ---------------------------------------------------------------- actions
  document.addEventListener("click", async (ev) => {
    const t = ev.target.closest("[data-toggle]");
    if (t) { const box = $(t.dataset.toggle); box.hidden = !box.hidden; t.setAttribute("aria-expanded", String(!box.hidden)); return; }

    const ses = ev.target.closest("[data-session]");
    if (ses) { S.followNew = false; return selectSession(ses.dataset.session); }

    const sc = ev.target.closest("[data-scenario]");
    if (sc) {
      sc.disabled = true; S.followNew = true;
      try { await api(`/api/demo/run/${sc.dataset.scenario}`, { method: "POST" }); } catch (e) { toast(e.message); }
      setTimeout(() => (sc.disabled = false), 1500);
      return;
    }

    const res = ev.target.closest("[data-resolve]");
    if (res) {
      const slip = res.closest("[data-approval]");
      slip.querySelectorAll("button").forEach((b) => (b.disabled = true));
      try {
        await api(`/api/approvals/${slip.dataset.approval}/resolve`, { method: "POST", body: JSON.stringify({ outcome: res.dataset.resolve }) });
        toast(res.dataset.resolve === "approved" ? "Approved. The agent will run it now." : "Denied. The agent will not run it.");
      } catch (e) { toast(e.message); }
      loadApprovals();
    }
  });

  $("verify-btn").onclick = async () => {
    const v = await api("/api/trail/verify");
    renderSeal(v);
    toast(v.ok ? `Verified: ${v.events} events, every hash matches.` : `Tampering found at #${v.issues[0].seq}.`);
  };

  $("tamper-edit").onclick = async () => {
    try {
      const t = await api("/api/demo/tamper", { method: "POST" });
      toast(`Simulated attacker edited event #${t.seq}: ${t.change}.`);
      S.followNew = false;
      await selectSession(t.session_id);
      renderSeal(await api("/api/trail/verify"));
      const li = document.querySelector(`.entry[data-seq="${t.seq}"]`);
      if (li) li.scrollIntoView({ block: "center" });
    } catch (e) { toast(e.message); }
  };

  $("reset-btn").onclick = async () => {
    if (!confirm("Delete the demo trail and start fresh?")) return;
    await api("/api/demo/reset", { method: "POST" });
    Object.assign(S, { sessions: [], selected: null, events: [], approvals: [], followNew: true });
    S.tampered.clear();
    $("trail").innerHTML = `<div class="session-head"><h1>No session selected</h1><p>Run a scenario on the left to watch an agent work.</p></div>`;
    await Promise.all([loadOverview(), loadSessions(), loadApprovals()]);
    connect(0);
    toast("Demo reset. The trail is empty.");
  };

  // ---------------------------------------------------------------- boot
  (async function boot() {
    try {
      await loadOverview();
      renderScenarios();
      await Promise.all([loadSessions(), loadApprovals()]);
      if (S.sessions.length) { S.followNew = false; await selectSession(S.sessions[0].id); }
      connect(S.overview.head || 0);
    } catch (e) {
      $("trail").innerHTML = `<div class="session-head"><h1>Can't reach the Agent Trail server</h1><p>${esc(e.message)}. Start it with <code>python -m agent_trail serve</code> and reload.</p></div>`;
    }
  })();
})();
