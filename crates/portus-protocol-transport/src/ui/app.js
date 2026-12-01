"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  let ws = null;

  function showBanner(msg) {
    const el = $("banner");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function clearBanner() {
    $("banner").classList.add("hidden");
  }

  function authHeaders() {
    const tok = $("bearer-token").value.trim();
    return tok ? { Authorization: "Bearer " + tok } : {};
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
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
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

  async function signAndResolve(card, ctrl) {
    const humanDid = $("human-did").value.trim();
    const seedHex = $("human-seed").value.trim();
    if (!humanDid || !seedHex) {
      const cmd = buildCliCommand(card, ctrl);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(cmd);
        showBanner("No browser signer key entered — copied CLI command to clipboard: " + cmd);
      } else {
        showBanner("Run in terminal: " + cmd);
      }
      return;
    }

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
      const json = await resp.json();
      if (!resp.ok) {
        const msg = (json && json.error && json.error.message) || ("HTTP " + resp.status);
        showBanner("Resolution rejected: " + msg);
        return;
      }
      showBanner("Resolved " + card.state_uri + " -> " + (json.state ? json.state.status : "OK"));
      await refreshAll();
    } catch (err) {
      showBanner("Signing error: " + String(err));
    }
  }

  function shellQuote(val) {
    return "'" + String(val).replace(/'/g, "'\\''") + "'";
  }

  function buildCliCommand(card, ctrl) {
    return (
      "portus-protocol deck resolve --url " + shellQuote(window.location.origin) +
      " --state-uri " + shellQuote(card.state_uri) +
      " --action-id " + shellQuote(ctrl.action_id) +
      " --intent " + shellQuote(ctrl.resolves_to_intent) +
      " --keyring portus.keyring.json --key-id owner_human"
    );
  }

  function urgencyClass(urgency) {
    if (urgency === "CRITICAL_INTERRUPT") return "pill pill-critical";
    if (urgency === "NEXT_BREAK") return "pill pill-next";
    return "pill pill-ambient";
  }

  function renderCards(cards) {
    const list = $("deck-list");
    list.textContent = "";
    if (!cards || cards.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "Attention Deck is clear — all agents are operating within policy bounds.";
      list.appendChild(empty);
      return;
    }

    for (const card of cards) {
      const el = document.createElement("article");
      el.className = "card";

      const head = document.createElement("div");
      head.className = "card-head";
      const uriEl = document.createElement("code");
      uriEl.textContent = card.state_uri;
      const urgency = (card.a2h_presentation && card.a2h_presentation.urgency) || "NEXT_BREAK";
      const pill = document.createElement("span");
      pill.className = urgencyClass(urgency);
      pill.textContent = urgency;
      head.appendChild(uriEl);
      head.appendChild(pill);
      el.appendChild(head);

      const h2 = document.createElement("h2");
      h2.className = "card-headline";
      h2.textContent = (card.a2h_presentation && card.a2h_presentation.headline) || card.state_uri;
      el.appendChild(h2);

      const meta = document.createElement("div");
      meta.className = "card-meta";
      const roleSpan = document.createElement("span");
      roleSpan.textContent = "Role: " + card.owner_role_uri;
      const quorumSpan = document.createElement("span");
      const q = card.quorum || { collected: 0, required: 1 };
      quorumSpan.textContent = "Quorum: " + q.collected + "/" + q.required;
      const ttlSpan = document.createElement("span");
      ttlSpan.textContent = card.ttl && card.ttl.remaining_seconds !== undefined && card.ttl.remaining_seconds !== null
        ? "TTL: " + card.ttl.remaining_seconds + "s remaining"
        : "TTL: none";
      meta.appendChild(roleSpan);
      meta.appendChild(quorumSpan);
      meta.appendChild(ttlSpan);
      el.appendChild(meta);

      if (Array.isArray(card.breach_reasons) && card.breach_reasons.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "card-breaches";
        for (const reason of card.breach_reasons) {
          const li = document.createElement("li");
          li.textContent = reason;
          ul.appendChild(li);
        }
        el.appendChild(ul);
      }

      const pre = document.createElement("pre");
      pre.className = "card-payload";
      pre.textContent = JSON.stringify(card.materialized_state || {}, null, 2);
      el.appendChild(pre);

      const actions = document.createElement("div");
      actions.className = "card-actions";
      const ctrls = (card.a2h_presentation && card.a2h_presentation.decision_controls) || [
        { action_id: "APPROVE_ONCE", label: "Approve", resolves_to_intent: "COMMIT" },
        { action_id: "REJECT_PROPOSAL", label: "Reject", resolves_to_intent: "REJECT" }
      ];
      for (const ctrl of ctrls) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = ctrl.resolves_to_intent === "REJECT" ? "btn btn-danger" : "btn";
        btn.textContent = ctrl.label;
        btn.addEventListener("click", () => { void signAndResolve(card, ctrl); });
        actions.appendChild(btn);
      }

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn";
      copyBtn.textContent = "Copy CLI";
      copyBtn.addEventListener("click", () => {
        const cmd = buildCliCommand(card, ctrls[0]);
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(cmd).then(() => showBanner("Copied CLI command: " + cmd));
        } else {
          showBanner("CLI command: " + cmd);
        }
      });
      actions.appendChild(copyBtn);

      el.appendChild(actions);
      list.appendChild(el);
    }
  }

  async function refreshAll() {
    clearBanner();
    const params = new URLSearchParams();
    const role = $("filter-role").value.trim();
    const urgency = $("filter-urgency").value.trim();
    if (role) params.set("role_uri", role);
    if (urgency) params.set("urgency", urgency);
    const qs = params.toString() ? "?" + params.toString() : "";

    try {
      const [deckResp, metricsResp] = await Promise.all([
        fetch("/v1/deck" + qs, { headers: authHeaders() }),
        fetch("/v1/metrics/attention", { headers: authHeaders() })
      ]);
      if (!deckResp.ok) {
        const err = await deckResp.json().catch(() => ({}));
        showBanner("Deck load failed (" + deckResp.status + "): " + ((err.error && err.error.message) || "Unauthorized"));
        return;
      }
      const deckData = await deckResp.json();
      renderCards(deckData.cards || []);

      if (metricsResp.ok) {
        const m = await metricsResp.json();
        $("m-total").textContent = String(m.total_states || 0);
        $("m-escalated").textContent = String(m.escalated || 0);
        $("m-committed").textContent = String(m.committed || 0);
        $("m-rejected").textContent = String(m.rejected || 0);
      }
    } catch (err) {
      showBanner("Network error: " + String(err));
    }
  }

  function connectStream() {
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const statusEl = $("ws-status");
    try {
      ws = new WebSocket(proto + "//" + window.location.host + "/v1/stream");
      ws.addEventListener("open", () => {
        const tok = $("bearer-token").value.trim();
        if (tok) {
          ws.send(JSON.stringify({ type: "auth", token: tok }));
        }
        statusEl.textContent = "Live";
        statusEl.className = "pill pill-ok";
      });
      ws.addEventListener("message", (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed && parsed.event === "auth:ok") {
            return;
          }
        } catch (_) {}
        void refreshAll();
      });
      ws.addEventListener("close", () => {
        statusEl.textContent = "Disconnected";
        statusEl.className = "pill pill-muted";
      });
    } catch (_) {
      statusEl.textContent = "Disconnected";
      statusEl.className = "pill pill-muted";
    }
  }

  $("btn-refresh").addEventListener("click", () => {
    void refreshAll();
    connectStream();
  });

  void refreshAll();
  connectStream();
})();
