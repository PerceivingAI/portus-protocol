"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const icon = (name) => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const shellQuote = (v) => "'" + String(v).replace(/'/g, "'\\''") + "'";
  const shortDid = (d) => (d && d.length > 22 ? d.slice(0, 14) + "…" + d.slice(-6) : String(d || ""));
  const shortRole = (uri) => String(uri || "").split("/").pop().replace(/[-_]/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  const humanKey = (k) => String(k).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

  let ws = null;
  let deckCards = [];
  let historyItems = [];
  let selectedUri = null;
  let activeFilter = "all";
  let query = "";
  let pendingDecision = null;
  let toastTimer = null;
  let inFlight = false;

  // Non-sensitive theme preference only (Obsidian dark default / Porcelain light)
  function syncThemeUi() {
    const isLight = document.documentElement.dataset.theme === "porcelain";
    const useEl = $("theme-icon");
    if (useEl) useEl.setAttribute("href", isLight ? "#i-moon" : "#i-sun");
    $("theme-btn").title = isLight ? "Switch to Dark theme" : "Switch to Light theme";
  }

  try {
    const saved = localStorage.getItem("portus.theme");
    if (saved === "obsidian" || saved === "porcelain") {
      document.documentElement.dataset.theme = saved;
    }
  } catch (_) {}
  syncThemeUi();

  function authHeaders() {
    const tok = $("bearer-token").value.trim();
    return tok ? { Authorization: "Bearer " + tok } : {};
  }

  function currentHumanDid() {
    return $("human-did").value.trim();
  }

  function currentSeedHex() {
    return $("human-seed").value.trim();
  }

  function notify(msg) {
    clearTimeout(toastTimer);
    $("toast").textContent = msg;
    $("toast").hidden = false;
    toastTimer = setTimeout(() => { $("toast").hidden = true; }, 3800);
  }

  // RFC 8785 (JCS) deterministic JSON canonicalization for ResolutionEnvelope signing
  function canonicalizeJson(val) {
    if (val === null || typeof val !== "object") {
      return JSON.stringify(val);
    }
    if (Array.isArray(val)) {
      return "[" + val.map(canonicalizeJson).join(",") + "]";
    }
    const keys = Object.keys(val).filter((k) => val[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJson(val[k])).join(",") + "}";
  }

  function hexToBytes(hex) {
    const clean = hex.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
      throw new Error("Ed25519 seed must be exactly 64 hex characters.");
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function toBase64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // Wrap a 32-byte raw Ed25519 seed into RFC 8410 PKCS#8 DER for WebCrypto importKey
  function seedToPkcs8(seedBytes) {
    const prefix = new Uint8Array([
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
      0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
    ]);
    const der = new Uint8Array(prefix.length + seedBytes.length);
    der.set(prefix, 0);
    der.set(seedBytes, prefix.length);
    return der;
  }

  function buildCliCommand(card, ctrl) {
    const actionId = ctrl ? ctrl.action_id : "APPROVE_ONCE";
    return (
      "portus-protocol deck sign --state-uri " + shellQuote(card.state_uri) +
      " --action-id " + shellQuote(actionId) +
      " --keyring portus.keyring.json --key-id owner_human --out env.json && " +
      "portus-protocol deck resolve --url " + shellQuote(window.location.origin) +
      " --envelope-file env.json"
    );
  }

  function cardCategory(c) {
    if (c.status === "COMMITTED" || c.status === "REJECTED") return "history";
    const me = currentHumanDid();
    const approved = (c.quorum && c.quorum.approved_by_dids) || [];
    if (me && approved.includes(me)) return "waiting";
    const urg = (c.a2h_presentation && c.a2h_presentation.urgency) || "NEXT_BREAK";
    if (urg === "CRITICAL_INTERRUPT") return "critical";
    if (urg === "NEXT_BREAK") return "next";
    return "digest";
  }

  function schemaIcon(schemaUri) {
    const uri = String(schemaUri || "");
    if (uri.includes("financial-commitment")) return "finance";
    if (uri.includes("deliverable-handoff")) return "box";
    if (uri.includes("schedule-slot")) return "calendar";
    return "layers";
  }

  function formatTtl(secs) {
    if (secs === null || secs === undefined) return "No deadline";
    if (secs <= 0) return "Expired";
    if (secs < 60) return secs + "s";
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return h > 0 ? h + "h " + m + "m" : m + "m";
  }

  function cardSub(c) {
    const cat = cardCategory(c);
    if (cat === "history") return c.status + " · " + shortRole(c.owner_role_uri);
    if (cat === "waiting") {
      const rem = Math.max(0, ((c.quorum && c.quorum.required) || 1) - ((c.quorum && c.quorum.collected) || 0));
      return "You signed · Waiting for " + rem + " co-signer";
    }
    const s = c.materialized_state || {};
    if (s.amount_usd !== undefined) {
      return "$" + Number(s.amount_usd).toLocaleString() + " " + (s.currency || "USD") + " · " + (s.counterparty_org || shortRole(c.owner_role_uri));
    }
    if (s.shift_minutes !== undefined) return "+" + s.shift_minutes + " min shift · " + shortRole(c.owner_role_uri);
    if (s.deliverable) return s.deliverable + " · " + (s.recipient_org || shortRole(c.owner_role_uri));
    return s.summary || shortRole(c.owner_role_uri);
  }

  function allItems() {
    const escalatedUris = new Set(deckCards.map((c) => c.state_uri));
    const filteredHistory = historyItems.filter((h) => !escalatedUris.has(h.state_uri));
    return deckCards.concat(filteredHistory);
  }

  function urgencyRank(c) {
    const cat = cardCategory(c);
    if (cat === "critical") return 0;
    if (cat === "next") return 1;
    if (cat === "digest") return 2;
    if (cat === "waiting") return 3;
    return 4;
  }

  function visible() {
    return allItems()
      .filter((c) => {
        const cat = cardCategory(c);
        const matchTab =
          activeFilter === "all" ? cat !== "history" :
          activeFilter === "history" ? cat === "history" :
          cat === activeFilter;
        if (!matchTab) return false;
        if (!query) return true;
        const hay = [
          c.state_uri, c.owner_role_uri, c.a2h_presentation && c.a2h_presentation.headline,
          ...(c.breach_reasons || []), JSON.stringify(c.materialized_state || {})
        ].join(" ").toLowerCase();
        return hay.includes(query);
      })
      .sort((a, b) => {
        const ra = urgencyRank(a);
        const rb = urgencyRank(b);
        if (ra !== rb) return ra - rb;
        const ta = a.ttl && a.ttl.remaining_seconds !== null && a.ttl.remaining_seconds !== undefined ? a.ttl.remaining_seconds : Number.MAX_SAFE_INTEGER;
        const tb = b.ttl && b.ttl.remaining_seconds !== null && b.ttl.remaining_seconds !== undefined ? b.ttl.remaining_seconds : Number.MAX_SAFE_INTEGER;
        return ta - tb;
      });
  }

  function renderHero(c, deadlineHtml) {
    const s = c.materialized_state || {};
    if (c.schema_uri === "schema://core/financial-commitment/v1" && s.amount_usd !== undefined) {
      const amt = Number(s.amount_usd);
      const amtStr = amt.toLocaleString("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 2 });
      const cur = esc(s.currency || "USD");
      const m = (c.breach_reasons || []).join(" ").match(/max_autonomous_spend_usd\s*\((\d+(?:\.\d+)?)\)/);
      let limitHtml = "";
      if (m && amt > 0) {
        const limit = Number(m[1]);
        const over = Math.max(0, amt - limit);
        const overPct = limit > 0 ? Math.round((over / limit) * 100) : 0;
        const withinW = Math.max(4, Math.min(100, (limit / amt) * 100));
        const overW = Math.max(0, 100 - withinW);
        limitHtml =
          `<div class="amount-context"><span>Autonomous limit: <b>$${limit.toLocaleString()}</b></span>` +
          `<span class="over">$${over.toLocaleString()} over limit (+${overPct}%)</span></div>` +
          `<div class="limit-bar" role="img" aria-label="$${limit} within limit, $${over} over limit">` +
          `<span class="bar-within" data-w="${withinW.toFixed(2)}"></span>` +
          `<span class="bar-over" data-w="${overW.toFixed(2)}"></span></div>`;
      }
      return `<section class="finance"><div class="hero-meta-row"><span class="amount-label">Requested commitment</span>${deadlineHtml}</div><span class="amount hero">${amtStr} <span class="currency">${cur}</span></span>${limitHtml}</section>`;
    }
    if (c.schema_uri === "schema://core/schedule-slot/v1") {
      return `<section class="generic"><div class="hero-meta-row"><span class="amount-label">Proposed schedule adjustment</span>${deadlineHtml}</div><span class="amount hero hero-compact">+${esc(s.shift_minutes ?? 0)} minutes${s.proposed_start ? " · " + esc(s.proposed_start) : ""}</span></section>`;
    }
    if (c.schema_uri === "schema://core/deliverable-handoff/v1") {
      return `<section class="generic"><div class="hero-meta-row"><span class="amount-label">External deliverable</span>${deadlineHtml}</div><span class="amount hero hero-compact">${esc(s.deliverable || c.state_uri)}</span></section>`;
    }
    if (c.schema_uri === "schema://core/task-negotiation/v1" && s.hops_used !== undefined) {
      return `<section class="generic"><div class="hero-meta-row"><span class="amount-label">Autonomous negotiation hops</span>${deadlineHtml}</div><span class="amount hero hero-compact">${esc(s.hops_used)} / ${esc(s.max_hops || s.hops_used)} hops</span></section>`;
    }
    return `<div class="hero-meta-row">${deadlineHtml}</div>`;
  }

  function render() {
    const list = visible();
    if (!list.some((c) => c.state_uri === selectedUri)) {
      selectedUri = list.length > 0 ? list[0].state_uri : null;
    }
    const active = deckCards;
    $("queue-count").textContent = active.length + " pending";
    $("signer-status-label").innerHTML = currentSeedHex() && currentHumanDid()
      ? 'Signer · <span class="ok">Ready</span>'
      : "Signer · Not set";

    const tabs = [
      ["all", "All", active.length],
      ["critical", "Critical", active.filter((c) => cardCategory(c) === "critical").length],
      ["next", "Next break", active.filter((c) => cardCategory(c) === "next").length],
      ["digest", "Digest", active.filter((c) => cardCategory(c) === "digest").length],
      ["waiting", "Waiting", active.filter((c) => cardCategory(c) === "waiting").length],
      ["history", "History", historyItems.length]
    ];
    $("overview").innerHTML = tabs.map(([id, label, count]) =>
      `<button class="metric" type="button" data-filter="${id}" aria-pressed="${activeFilter === id}">${label} <strong>${count}</strong></button>`
    ).join("");

    $("queue").innerHTML = list.length ? list.map((c) => {
      const cat = cardCategory(c);
      const statusTag =
        cat === "critical" ? '<span class="queue-status qs-critical"><i class="dot"></i>Critical</span>' :
        cat === "next" ? '<span class="queue-status qs-next"><i class="dot"></i>Next break</span>' :
        cat === "waiting" ? '<span class="queue-status qs-waiting">Signed</span>' :
        cat === "history" ? `<span class="queue-status ${c.status === "REJECTED" ? "qs-rejected" : "qs-history"}">${esc(c.status)}</span>` : "";
      const headline = (c.a2h_presentation && c.a2h_presentation.headline) || c.state_uri;
      const ttl = c.ttl ? formatTtl(c.ttl.remaining_seconds) : "";
      return `
        <button class="queue-item ${selectedUri === c.state_uri ? "selected" : ""}" type="button" data-uri="${esc(c.state_uri)}" aria-current="${selectedUri === c.state_uri ? "true" : "false"}">
          <span class="queue-icon">${icon(schemaIcon(c.schema_uri))}</span>
          <span>
            <span class="queue-title">${esc(headline)}</span>
            <span class="queue-sub">${esc(cardSub(c))}</span>
          </span>
          <span class="queue-end">
            ${statusTag}
            <span>${esc(ttl)}</span>
          </span>
        </button>`;
    }).join("") : '<div class="empty-queue">Attention Deck is clear — no matching requests.</div>';

    const idx = list.findIndex((c) => c.state_uri === selectedUri);
    renderDetail(idx >= 0 ? list[idx] : null, idx, list.length);
  }

  function renderDetail(c, idx, total) {
    if (!c) {
      $("detail").innerHTML = '<div class="empty-detail"><h1>Attention Deck is clear</h1><span>All agents are operating within policy bounds.</span></div>';
      $("floating-stepper").hidden = true;
      return;
    }
    const cat = cardCategory(c);
    const done = cat === "waiting" || cat === "history";
    const isCritical = cat === "critical";
    const ttlSecs = c.ttl ? c.ttl.remaining_seconds : null;
    const ttlStr = formatTtl(ttlSecs);
    const details = Object.entries(c.materialized_state || {}).map(([k, v]) => [humanKey(k), typeof v === "object" ? JSON.stringify(v) : String(v)]);
    const me = currentHumanDid();

    const quorum = c.quorum || { required: 1, collected: 0, approved_by_dids: [], locked_action_id: null };
    const approvedSet = new Set(quorum.approved_by_dids || []);
    const allSigners = Array.from(new Set([].concat(quorum.approved_by_dids || [], c.escalation_human_dids || [])));
    const signersHtml = allSigners.length ? allSigners.map((did) => {
      const signed = approvedSet.has(did);
      const isMe = me && did === me;
      return `
        <div class="signer">
          <span class="signer-dot ${signed ? "done" : ""}" aria-hidden="true">${signed ? icon("check") : ""}</span>
          <div>
            <div class="signer-name">${isMe ? "You (current human DID)" : "Authorized signer"}</div>
            <div class="signer-did">${esc(shortDid(did))}</div>
            <div class="signer-state ${signed ? "approved" : ""}">${signed ? "Signed" : "Pending"}</div>
          </div>
        </div>`;
    }).join("") : '<div class="signer-state">No human signers recorded.</div>';

    const ctrls = (c.a2h_presentation && c.a2h_presentation.decision_controls) || (
      cat === "history" ? [] : [
        { action_id: "APPROVE_ONCE", label: "Approve", resolves_to_intent: "COMMIT" },
        { action_id: "REJECT_PROPOSAL", label: "Reject", resolves_to_intent: "REJECT" }
      ]
    );
    const lockedId = quorum.locked_action_id;
    const indexed = ctrls.map((ctrl, i) => ({ ctrl, i }));
    const rejects = indexed.filter((x) => x.ctrl.resolves_to_intent === "REJECT");
    const commits = indexed.filter((x) => x.ctrl.resolves_to_intent !== "REJECT");
    const primaryCommit = commits.find((x) => !lockedId || x.ctrl.action_id === lockedId) || commits[0] || null;
    const secondaryCommits = commits.filter((x) => x !== primaryCommit);
    const orderedBtns = rejects.concat(secondaryCommits, primaryCommit ? [primaryCommit] : []);

    const actionBtnsHtml = orderedBtns.map(({ ctrl, i }) => {
      const isReject = ctrl.resolves_to_intent === "REJECT";
      const isPrimary = primaryCommit && i === primaryCommit.i;
      const lockedOut = !isReject && lockedId && ctrl.action_id !== lockedId;
      const cls = isReject ? "action reject" : isPrimary ? "action primary" : "action secondary";
      const ic = isReject ? icon("x") : isPrimary ? icon("check") : "";
      const disabled = done || lockedOut || inFlight;
      const titleAttr = lockedOut ? ` title="Quorum is locked to ${esc(lockedId)}"` : "";
      return `<button class="${cls}" type="button" data-ctrl="${i}" ${disabled ? "disabled" : ""}${titleAttr}>${ic}${esc(ctrl.label)}</button>`;
    }).join("");

    const deadlineHtml = `<div class="deadline ${isCritical ? "" : "neutral-deadline"}">${icon("clock")}<span>${ttlStr === "No deadline" ? ttlStr : (done ? "TTL: " : "Expires in ") + "<b>" + esc(ttlStr) + "</b>"}</span></div>`;
    const breaches = c.breach_reasons || [];
    const headline = (c.a2h_presentation && c.a2h_presentation.headline) || c.state_uri;

    $("detail").innerHTML = `
      <button class="mobile-back" id="mobile-back" type="button">${icon("chev-l")}Attention (${total})</button>
      <div class="request-head">
        <p class="metadata">${esc(shortRole(c.owner_role_uri))} · <code>${esc(c.owner_role_uri)}</code></p>
        <div class="headline-row">
          <h1>${esc(headline)}</h1>
          ${actionBtnsHtml ? `<div class="decision-group">${actionBtnsHtml}</div>` : ""}
        </div>
      </div>

      ${renderHero(c, deadlineHtml)}

      <section class="reason">
        <h2>${cat === "waiting" ? "Waiting on co-signer" : cat === "history" ? "Final status: " + esc(c.status) : "Why your attention is needed"}</h2>
        ${breaches.length
          ? `<ul class="reason-list">${breaches.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>`
          : '<ul class="reason-list"><li>No active policy breaches recorded.</li></ul>'}
      </section>

      <div class="lower">
        <section class="info">
          <h2 class="section-title">Request details</h2>
          <dl>${details.map(([k, v]) => `<div class="info-row"><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("")}</dl>
        </section>
        <section class="approval">
          <h2 class="section-title">Approval status</h2>
          <p class="quorum"><b>${quorum.collected} of ${quorum.required}</b> approvals received${lockedId ? `<span class="locked-note">Locked: ${esc(lockedId)}</span>` : ""}</p>
          <div class="signers">${signersHtml}</div>
        </section>
      </div>

      <details class="tech">
        <summary>Technical URIs &amp; raw JSON payload</summary>
        ${cat !== "history" ? `<div class="tech-actions"><button class="action copy" data-action="copy-cli" type="button">${icon("copy")}Copy CLI sign &amp; resolve</button></div>` : ""}
        <pre>${esc(JSON.stringify({ state_uri: c.state_uri, owner_role_uri: c.owner_role_uri, schema_uri: c.schema_uri, current_version: c.current_version, status: c.status, quorum: c.quorum, ttl: c.ttl, materialized_state: c.materialized_state }, null, 2))}</pre>
      </details>`;

    $("detail").querySelectorAll("[data-w]").forEach((el) => { el.style.width = el.dataset.w + "%"; });

    const backBtn = $("mobile-back");
    if (backBtn) backBtn.addEventListener("click", () => $("layout").classList.remove("detail-open"));

    const stepper = $("floating-stepper");
    if (total > 1) {
      stepper.hidden = false;
      stepper.innerHTML = `
        <button class="step-btn" type="button" data-step="-1" ${idx <= 0 ? "disabled" : ""} aria-label="Previous request">${icon("chev-l")}</button>
        <span class="step-counter">${idx + 1} / ${total}</span>
        <button class="step-btn" type="button" data-step="1" ${idx >= total - 1 ? "disabled" : ""} aria-label="Next request">${icon("chev-r")}</button>`;
    } else {
      stepper.hidden = true;
    }
  }

  function stepSelection(delta) {
    const list = visible();
    if (!list.length) return;
    const i = list.findIndex((c) => c.state_uri === selectedUri);
    const next = list[Math.max(0, Math.min(list.length - 1, i + delta))];
    if (next) { selectedUri = next.state_uri; render(); }
  }

  async function signAndResolve(card, ctrl) {
    const humanDid = currentHumanDid();
    const seedHex = currentSeedHex();
    if (!humanDid || !seedHex) {
      const cmd = buildCliCommand(card, ctrl);
      try {
        await navigator.clipboard.writeText(cmd);
        notify("No browser signer set — copied CLI command to clipboard.");
      } catch (_) {
        notify("Run in terminal: " + cmd);
      }
      return;
    }

    inFlight = true;
    render();
    try {
      const seedBytes = hexToBytes(seedHex);
      const pkcs8 = seedToPkcs8(seedBytes);
      const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
      const unsigned = {
        state_uri: card.state_uri,
        human_did: humanDid,
        action_id: ctrl.action_id,
        resolves_to_intent: ctrl.resolves_to_intent,
        timestamp: new Date().toISOString()
      };
      if (ctrl.preset_payload_override) {
        unsigned.payload_override = ctrl.preset_payload_override;
      }
      const canon = canonicalizeJson(unsigned);
      const sigBuf = await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(canon));
      const envelope = Object.assign({}, unsigned, { signature: toBase64Url(new Uint8Array(sigBuf)) });

      const resp = await fetch("/v1/deck/resolve", {
        method: "POST",
        headers: Object.assign({ "Content-Type": "application/json" }, authHeaders()),
        body: JSON.stringify({
          state_uri: envelope.state_uri,
          human_did: envelope.human_did,
          action_id: envelope.action_id,
          resolves_to_intent: envelope.resolves_to_intent,
          payload_override: envelope.payload_override || null,
          resolution_envelope: envelope
        })
      });
      const json = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        const msg = (json && json.error && json.error.message) || ("HTTP " + resp.status);
        notify("Resolution rejected: " + msg);
        return;
      }
      notify("Resolved " + card.state_uri + " -> " + (json.state ? json.state.status : "OK"));
      selectedUri = null;
      await refreshAll();
    } catch (err) {
      notify("Signing error: " + String(err));
    } finally {
      inFlight = false;
      render();
    }
  }

  function renderRoleHealth(roles) {
    const unhealthy = (roles || []).filter((r) => r.health && r.health.status && r.health.status !== "HEALTHY");
    const wrap = $("health-wrap");
    if (!unhealthy.length) {
      wrap.hidden = true;
      return;
    }
    wrap.hidden = false;
    const hasUnreachable = unhealthy.some((r) => r.health.status === "QUORUM_UNREACHABLE");
    $("health-btn").className = "telemetry-btn " + (hasUnreachable ? "unreachable" : "rotation");
    $("health-label").textContent = unhealthy.length + (unhealthy.length === 1 ? " role needs attention" : " roles need attention");
    $("health-list").innerHTML = unhealthy.map((r) => {
      const st = r.health.status;
      const cls = st === "QUORUM_UNREACHABLE" ? "badge-crit" : "badge-warn";
      const inactiveCount = (r.health.inactive_human_dids || []).length;
      const activeCount = (r.health.active_human_dids || []).length;
      return `
        <div class="popover-role">
          <code>${esc(r.role_uri)}</code><span class="badge-status ${cls}">${esc(st)}</span>
          <p>${inactiveCount} inactive human key(s); ${activeCount} active (quorum required: ${esc(r.quorum_required)}).</p>
        </div>`;
    }).join("");
  }

  async function refreshAll() {
    try {
      const headers = authHeaders();
      const [deckResp, metricsResp, rolesResp, stateResp] = await Promise.all([
        fetch("/v1/deck", { headers }),
        fetch("/v1/metrics/attention", { headers }),
        fetch("/v1/roles", { headers }),
        fetch("/v1/state", { headers })
      ]);

      if (!deckResp.ok) {
        const err = await deckResp.json().catch(() => ({}));
        notify("Deck load failed (" + deckResp.status + "): " + ((err.error && err.error.message) || "Unauthorized"));
        return;
      }

      const deckData = await deckResp.json();
      deckCards = deckData.cards || [];

      if (metricsResp.ok) {
        const m = await metricsResp.json();
        $("m-autonomy").textContent = m.autonomy_rate_pct !== null && m.autonomy_rate_pct !== undefined
          ? m.autonomy_rate_pct + "%"
          : "—";
        $("m-counts").textContent = (m.committed || 0) + " committed · " + (m.rejected || 0) + " rejected";
      }

      if (rolesResp.ok) {
        const rd = await rolesResp.json();
        renderRoleHealth(rd.roles || []);
      }

      if (stateResp.ok) {
        const sd = await stateResp.json();
        const states = sd.states || sd.state_objects || [];
        historyItems = states
          .filter((s) => s.status === "COMMITTED" || s.status === "REJECTED")
          .slice(0, 50)
          .map((s) => ({
            state_uri: s.state_uri,
            org_namespace: s.org_namespace,
            schema_uri: s.schema_uri,
            owner_role_uri: s.owner_role_uri,
            current_version: s.current_version,
            status: s.status,
            materialized_state: s.materialized_state || {},
            a2h_presentation: { urgency: "AMBIENT_DIGEST", headline: s.state_uri, decision_controls: [] },
            breach_reasons: [],
            escalation_human_dids: [],
            quorum: { required: 1, collected: s.status === "COMMITTED" ? 1 : 0, approved_by_dids: [], locked_action_id: null },
            ttl: { escalated_at: s.updated_at, expires_at: null, remaining_seconds: null }
          }));
      }

      render();
    } catch (err) {
      notify("Network error: " + String(err));
    }
  }

  function setWsState(connected) {
    $("ws-status").textContent = connected ? "Live" : "Disconnected";
    $("ws-dot").className = connected ? "live" : "offline";
  }

  function connectStream() {
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    try {
      ws = new WebSocket(proto + "//" + window.location.host + "/v1/stream");
      ws.addEventListener("open", () => {
        const tok = $("bearer-token").value.trim();
        if (tok) {
          ws.send(JSON.stringify({ type: "auth", token: tok }));
        }
        setWsState(true);
      });
      ws.addEventListener("message", (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed && parsed.event === "auth:ok") return;
        } catch (_) {}
        void refreshAll();
      });
      ws.addEventListener("close", () => setWsState(false));
    } catch (_) {
      setWsState(false);
    }
  }

  // Event bindings
  $("queue").addEventListener("click", (e) => {
    const b = e.target.closest("[data-uri]");
    if (b) {
      selectedUri = b.dataset.uri;
      $("layout").classList.add("detail-open");
      render();
    }
  });
  $("overview").addEventListener("click", (e) => {
    const b = e.target.closest("[data-filter]");
    if (b) { activeFilter = b.dataset.filter; render(); }
  });
  $("search").addEventListener("input", (e) => {
    query = e.target.value.trim().toLowerCase();
    render();
  });
  $("floating-stepper").addEventListener("click", (e) => {
    const stepBtn = e.target.closest("[data-step]");
    if (stepBtn && !stepBtn.disabled) stepSelection(Number(stepBtn.dataset.step));
  });

  $("detail").addEventListener("click", async (e) => {
    const c = allItems().find((x) => x.state_uri === selectedUri);
    if (!c) return;
    if (e.target.closest('[data-action="copy-cli"]')) {
      const ctrls = (c.a2h_presentation && c.a2h_presentation.decision_controls) || [];
      const cmd = buildCliCommand(c, ctrls[0]);
      try { await navigator.clipboard.writeText(cmd); notify("Copied CLI sign & resolve command."); }
      catch (_) { notify("CLI: " + cmd); }
      return;
    }
    const ctrlBtn = e.target.closest("[data-ctrl]");
    if (!ctrlBtn || ctrlBtn.disabled) return;
    const ctrls = (c.a2h_presentation && c.a2h_presentation.decision_controls) || [
      { action_id: "APPROVE_ONCE", label: "Approve", resolves_to_intent: "COMMIT" },
      { action_id: "REJECT_PROPOSAL", label: "Reject", resolves_to_intent: "REJECT" }
    ];
    const ctrl = ctrls[Number(ctrlBtn.dataset.ctrl)];
    const isReject = ctrl.resolves_to_intent === "REJECT";
    const hasSigner = Boolean(currentHumanDid() && currentSeedHex());
    pendingDecision = { card: c, ctrl };
    $("confirm-title").textContent = isReject ? "Confirm rejection" : "Confirm: " + ctrl.label;
    $("confirm-text").textContent = ctrl.label + " on " + c.state_uri + "? " + (
      hasSigner
        ? "Signs a zero-custody ResolutionEnvelope locally via WebCrypto Ed25519."
        : "No browser signer key is loaded — confirming will copy the terminal CLI sign + resolve command."
    );
    const cb = $("confirm-action");
    cb.textContent = hasSigner ? (isReject ? "Confirm rejection" : "Confirm & Sign") : "Copy CLI command";
    cb.className = "action " + (isReject && hasSigner ? "reject-confirm" : "primary");
    $("confirm").returnValue = "";
    $("confirm").showModal();
  });

  $("confirm").addEventListener("close", () => {
    if ($("confirm").returnValue === "confirm" && pendingDecision) {
      const { card, ctrl } = pendingDecision;
      void signAndResolve(card, ctrl);
    }
    pendingDecision = null;
  });

  $("health-btn").addEventListener("click", () => {
    const open = $("health-popover").hidden;
    $("health-popover").hidden = !open;
    $("health-btn").setAttribute("aria-expanded", String(open));
  });
  $("settings-btn").addEventListener("click", () => $("settings-dialog").showModal());
  $("settings-cancel").addEventListener("click", () => $("settings-dialog").close());
  $("settings-save").addEventListener("click", () => {
    $("settings-dialog").close();
    render();
    void refreshAll();
    connectStream();
    notify(currentSeedHex() && currentHumanDid() ? "In-memory WebCrypto signer ready." : "Connection settings applied.");
  });
  $("theme-btn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "porcelain" ? "obsidian" : "porcelain";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("portus.theme", next); } catch (_) {}
    syncThemeUi();
  });
  $("refresh-btn").addEventListener("click", () => {
    void refreshAll();
    connectStream();
  });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      void refreshAll();
      if (!ws || ws.readyState !== WebSocket.OPEN) connectStream();
    }
  });

  document.addEventListener("pointerdown", (e) => {
    if (!$("health-wrap").contains(e.target)) {
      $("health-popover").hidden = true;
      $("health-btn").setAttribute("aria-expanded", "false");
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !$("confirm").open && !$("settings-dialog").open) {
      e.preventDefault();
      $("search").focus();
      $("search").select();
      return;
    }
    if (e.key === "Escape") {
      $("layout").classList.remove("detail-open");
      return;
    }
    if (["INPUT", "BUTTON", "TEXTAREA", "SUMMARY"].includes(document.activeElement && document.activeElement.tagName) || $("confirm").open || $("settings-dialog").open) {
      return;
    }
    if (e.key === "ArrowDown") { e.preventDefault(); stepSelection(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); stepSelection(-1); }
  });

  // Live TTL countdown tick every 30 seconds between server refreshes
  setInterval(() => {
    let changed = false;
    for (const c of deckCards) {
      if (c.ttl && typeof c.ttl.remaining_seconds === "number" && c.ttl.remaining_seconds > 0) {
        c.ttl.remaining_seconds = Math.max(0, c.ttl.remaining_seconds - 30);
        changed = true;
      }
    }
    if (changed) render();
  }, 30000);

  if (/Mac|iPhone|iPad/.test(navigator.platform)) $("shortcut").textContent = "⌘ K";

  void refreshAll();
  connectStream();
})();
