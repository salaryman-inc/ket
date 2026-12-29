(function () {
  "use strict";

  const TOKEN_KEY = "ket_daemon_bearer_token";
  const SSE_BASE_BACKOFF_MS = 500;
  const SSE_MAX_BACKOFF_MS = 15000;
  let state = null;
  let selectedNodeId = null;
  let sseController = null;
  let sseReconnectTimer = null;
  let sseAttempt = 0;
  let sseHasConnected = false;
  let sseLastEventId = null;
  let editorDirty = false;
  let lastPreparedExcise = null;
  let lastPreparedApr = null;

  const $ = (id) => document.getElementById(id);

  function parseHashParams() {
    const hash = window.location.hash.replace(/^#/, "");
    if (!hash) return {};
    const params = {};
    for (const part of hash.split("&")) {
      const [k, v] = part.split("=");
      if (k) params[decodeURIComponent(k)] = decodeURIComponent(v || "");
    }
    return params;
  }

  function initFromHash() {
    const params = parseHashParams();
    if (params.token) {
      sessionStorage.setItem(TOKEN_KEY, params.token);
      const rest = Object.entries(params)
        .filter(([k]) => k !== "token")
        .map(([k, v]) => encodeURIComponent(k) + "=" + encodeURIComponent(v))
        .join("&");
      history.replaceState(null, "", window.location.pathname + (rest ? "#" + rest : ""));
    }
    if (params.superposition) {
      selectedNodeId = params.superposition;
      activateTab("superpositions");
    }
  }

  function getToken() {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  }

  function authHeaders(extra) {
    const headers = Object.assign({}, extra || {});
    const token = getToken();
    if (token) headers["Authorization"] = "Bearer " + token;
    return headers;
  }

  async function apiFetch(path, opts) {
    const options = Object.assign({}, opts || {});
    options.headers = authHeaders(options.headers);
    const resp = await fetch(path, options);
    if (resp.status === 401) {
      openAuthDialog();
      throw new Error("Unauthorized (401): provide bearer token from .ket/daemon.json");
    }
    const text = await resp.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : {};
    } catch (_) {
      json = { raw: text };
    }
    return { status: resp.status, ok: resp.ok, body: json };
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function activateTab(tabName) {
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "panel-" + tabName);
    });
  }

  function appendEvent(name, data) {
    const list = $("sse-log");
    const li = document.createElement("li");
    const ts = new Date().toLocaleTimeString();
    li.innerHTML =
      "<span>[" + escapeHtml(ts) + "]</span> <strong>" +
      escapeHtml(name) + "</strong> " + escapeHtml(data);
    list.prepend(li);
    while (list.children.length > 40) list.removeChild(list.lastChild);
  }

  function setSseStatus(label, kind) {
    const pill = $("sse-pill");
    pill.textContent = "SSE: " + label;
    pill.className = "pill pill-" + kind;
  }

  function nextSseBackoffMs(attempt) {
    const exp = Math.min(
      SSE_MAX_BACKOFF_MS,
      SSE_BASE_BACKOFF_MS * Math.pow(2, Math.min(attempt, 10))
    );
    const jittered = Math.round(exp * (0.75 + Math.random() * 0.5));
    return Math.min(SSE_MAX_BACKOFF_MS, Math.max(SSE_BASE_BACKOFF_MS, jittered));
  }

  function cancelSseReconnect() {
    if (sseReconnectTimer !== null) {
      clearTimeout(sseReconnectTimer);
      sseReconnectTimer = null;
    }
  }

  function scheduleSseReconnect(controller, reason) {
    if (controller.signal.aborted || controller !== sseController) return;
    const delayMs = nextSseBackoffMs(sseAttempt);
    sseAttempt += 1;
    setSseStatus("Reconnecting", "warn");
    appendEvent("reconnect", (reason || "stream closed") + " (retry in " + delayMs + "ms)");
    cancelSseReconnect();
    sseReconnectTimer = setTimeout(() => {
      sseReconnectTimer = null;
      connectSse();
    }, delayMs);
  }

  async function connectSse() {
    cancelSseReconnect();
    if (sseController) sseController.abort();
    const controller = new AbortController();
    sseController = controller;
    setSseStatus(sseHasConnected ? "Reconnecting" : "Connecting", sseHasConnected ? "warn" : "muted");
    let reader = null;
    try {
      const sseHeaders = authHeaders({ Accept: "text/event-stream" });
      if (sseLastEventId !== null) {
        sseHeaders["Last-Event-ID"] = String(sseLastEventId);
      }
      const resp = await fetch("/events", {
        headers: sseHeaders,
        signal: controller.signal,
      });
      if (controller.signal.aborted || controller !== sseController) return;
      if (resp.status === 401) {
        sseAttempt = 0;
        setSseStatus("Auth Required", "warn");
        openAuthDialog();
        return;
      }
      if (!resp.ok || !resp.body) {
        throw new Error("SSE HTTP " + resp.status);
      }
      const isReconnect = sseHasConnected;
      sseHasConnected = true;
      sseAttempt = 0;
      setSseStatus("Live", "ok");
      if (isReconnect) {
        appendEvent("reconnected", "SSE stream restored; refreshing state");
        refreshState();
      }
      reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let evName = "message";
      let evId = null;
      let evData = [];
      const flushLine = (line) => {
        if (line === "") {
          if (evData.length > 0) {
            const rawPayload = evData.join("\n");
            let displayName = evName;
            let displayBody = rawPayload;
            let envelope = null;
            try {
              const parsed = JSON.parse(rawPayload);
              if (parsed && parsed.schemaVersion === 1 && typeof parsed.type === "string") {
                envelope = parsed;
                displayName = parsed.type;
                displayBody = "#" + parsed.seq + " " + JSON.stringify(parsed.payload || {});
                if (typeof parsed.seq === "number") {
                  sseLastEventId = parsed.seq;
                }
              }
            } catch (_) {}
            if (envelope === null && evId !== null && /^\d+$/.test(evId)) {
              sseLastEventId = Number(evId);
            }
            appendEvent(displayName, displayBody);
            if (displayName !== "stream.connected" && displayName !== "connected") {
              refreshState();
            }
          }
          evName = "message";
          evId = null;
          evData = [];
        } else if (line.startsWith("id:")) {
          const parsedId = line.slice(3).trim();
          if (parsedId) evId = parsedId;
        } else if (line.startsWith("event:")) {
          evName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          evData.push(line.slice(5).trim());
        }
      };
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          buf += decoder.decode();
          if (buf.length > 0) {
            for (const line of buf.split(/\r?\n/)) flushLine(line);
            flushLine("");
          }
          throw new Error("SSE stream closed (EOF)");
        }
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split(/\r?\n/);
        buf = lines.pop() || "";
        for (const line of lines) flushLine(line);
      }
    } catch (err) {
      if (reader) {
        try {
          reader.cancel();
        } catch (_) {}
      }
      scheduleSseReconnect(controller, err && err.message ? err.message : "stream closed");
    }
  }

  async function refreshState() {
    try {
      const res = await apiFetch("/api/ui/state");
      if (!res.ok) return;
      state = res.body;
      renderAll();
    } catch (_) {
    }
  }

  function renderAll() {
    if (!state) return;
    const sups = state.superpositions || [];
    const conflicts = state.causalConflicts || [];
    const totalConflicts = sups.length + conflicts.length;

    $("frontier-pill").textContent = "Frontier: " + state.frontier;
    const shortMerkle = (state.merkleRoot || "").slice(0, 12);
    $("merkle-pill").textContent = "Merkle: " + (shortMerkle || "-");
    $("merkle-pill").title = state.merkleRoot || "";
    const cPill = $("conflict-pill");
    cPill.textContent = totalConflicts + (totalConflicts === 1 ? " Conflict" : " Conflicts");
    cPill.className = "pill " + (totalConflicts > 0 ? "pill-warn" : "pill-ok");
    $("tab-sup-count").textContent = String(totalConflicts);

    $("m-frontier").textContent = state.frontier;
    $("m-tips").textContent = "Tips: " + ((state.tips || []).join(", ") || "genesis");
    $("m-nodes").textContent = String(state.nodeCount || 0);
    $("m-merkle").textContent = "Merkle: " + (state.merkleRoot || "-");
    $("m-conflicts").textContent = String(totalConflicts);
    $("m-pending").textContent = "Pending patches: " + ((state.pendingPatches || []).length);

    const integ = (state.auditLog && state.auditLog.integrity) || {};
    $("m-integrity").textContent = integ.ok ? "Verified" : "Integrity Error";
    $("m-checked").textContent =
      (integ.checkedEntries || 0) + " entries verified (ML-DSA-87 + SHA-512)";
    const dagBadge = $("dag-integrity-badge");
    dagBadge.textContent = integ.ok
      ? "Chain & ML-DSA-87 OK (" + (integ.checkedEntries || 0) + ")"
      : "Integrity Alert";
    dagBadge.className = "pill " + (integ.ok ? "pill-ok" : "pill-danger");

    renderTracks();
    renderProposals();
    renderSuperpositions();
    renderAuditDag();
    renderNarrative();
    renderActors();
  }

  function populateTrackSelect(selectEl, tracks, preferred) {
    if (!selectEl) return;
    const prev = selectEl.value;
    selectEl.innerHTML = tracks
      .map((t) => '<option value="' + escapeHtml(t.name) + '">' + escapeHtml(t.name) + "</option>")
      .join("");
    if (tracks.some((t) => t.name === prev)) {
      selectEl.value = prev;
    } else if (preferred && tracks.some((t) => t.name === preferred)) {
      selectEl.value = preferred;
    }
  }

  function renderTracks() {
    const tracks = (state.tracks && state.tracks.tracks) || [];
    const defaultLanding = (state.tracks && state.tracks.defaultLanding) || (tracks[0] && tracks[0].name) || "";
    const defaultProposalBase = (state.tracks && state.tracks.defaultProposalBase) || defaultLanding;
    populateTrackSelect($("apr-track"), tracks, defaultProposalBase);
    populateTrackSelect($("cos-track"), tracks, defaultLanding);
    const el = $("tracks-list");
    if (!tracks.length) {
      el.innerHTML = '<p class="hint">No tracks configured.</p>';
      return;
    }
    el.innerHTML = tracks
      .map((t) => {
        const label = t.name + "@F" + (t.frontierIndex != null ? t.frontierIndex : (t.patchIds || []).length);
        const gate = t.requireApproval
          ? '<span class="pill pill-warn">Approval Gate</span>'
          : '<span class="pill pill-ok">Direct</span>';
        const upstreams = (t.integrateFrom || []).length
          ? ' &bull; from: ' + escapeHtml(t.integrateFrom.join(", "))
          : "";
        return (
          '<div class="track-card">' +
          '<div class="track-name">' + escapeHtml(label) + "</div>" +
          '<div class="track-meta">Patches: ' + ((t.patchIds || []).length) + upstreams + "</div>" +
          '<div class="track-gate">' + gate + "</div>" +
          "</div>"
        );
      })
      .join("");
  }

  function renderProposals() {
    const proposals = (state.tracks && state.tracks.proposals) || [];
    const defaultProposalBase = (state.tracks && state.tracks.defaultProposalBase) || "";
    const el = $("proposals-list");
    if (!proposals.length) {
      el.innerHTML = '<p class="hint">No active proposals. Create one with <code>ket proposal create</code>.</p>';
      return;
    }
    el.innerHTML = proposals
      .map((p) => {
        const cleanPill = p.clean
          ? '<span class="pill pill-ok">clean</span>'
          : '<span class="pill pill-danger">' + escapeHtml(p.conflictCount || 0) + ' conflict(s)</span>';
        const approved = (p.approvals || []).length
          ? "Approved by: " + escapeHtml(p.approvals.map((a) => a.approverId + " (" + a.targetTrack + ")").join(", "))
          : (p.approvedBy || []).length
            ? "Approved by: " + escapeHtml(p.approvedBy.join(", "))
            : "Awaiting independent approval";
        const propAuthors = (p.authors && p.authors.length ? p.authors : [p.author]).join(", ");
        const targetTrack = p.baseTrack || defaultProposalBase;
        return (
          '<div class="proposal-item">' +
          "<div>" +
          '<div><strong class="mono">proposal:' + escapeHtml(p.slug) + "</strong> " +
          "revision " + (p.revision || 1) + " " + cleanPill + " " +
          '<span class="pill pill-muted">base ' + escapeHtml(p.baseFrontier || targetTrack) + "</span> " +
          '<span class="pill pill-muted">rebases: ' + escapeHtml(p.rebaseCount || 0) + "</span></div>" +
          '<div class="hint">Author: <code>' + escapeHtml(propAuthors) + "</code> &bull; " + approved + "</div>" +
          "</div>" +
          '<div class="btn-row">' +
          '<button class="btn btn-sm btn-primary" data-approve-slug="' + escapeHtml(p.slug) + '" data-target-track="' + escapeHtml(targetTrack) + '" type="button">Approve</button>' +
          "</div>" +
          "</div>"
        );
      })
      .join("");

    el.querySelectorAll("[data-approve-slug]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("apr-slug").value = btn.getAttribute("data-approve-slug");
        $("apr-kind").value = "proposal_approve";
        $("apr-track").value = btn.getAttribute("data-target-track") || defaultProposalBase;
        activateTab("approvals");
      });
    });
  }

  function resolutionInput() {
    const editor = $("res-code");
    return editor.dataset.take
      ? {take: Number(editor.dataset.take), parents: JSON.parse(editor.dataset.parents)}
      : {code: editor.value};
  }

  function renderSuperpositions() {
    const sups = state.superpositions || [];
    const conflicts = state.causalConflicts || [];
    const list = $("sup-list");
    if (!sups.length) {
      list.innerHTML = '<p class="hint">No active superpositions. Frontier is clean.</p>';
    } else {
      list.innerHTML = sups
        .map((s) => {
          const active = s.nodeId === selectedNodeId ? " selected" : "";
          const authors = (s.variants || []).map((v) => v.author).join(" vs ");
          return (
            '<button type="button" class="sup-item' + active + '" data-node="' + escapeHtml(s.nodeId) + '">' +
            '<div class="sup-sym">' + escapeHtml(s.symbol) + "</div>" +
            '<div class="sup-sub mono">' + escapeHtml(s.nodeId) + "</div>" +
            (s.ownerActorId ? '<div class="sup-sub">Owner ' + escapeHtml(s.ownerActorId) +
              " · " + Math.max(0, Math.floor(Date.now() / 1000) - Number(s.createdAt)) + "s · " +
              Number(s.attemptCount) + " failed attempts · " +
              (s.escalated ? "Escalated (" + escapeHtml(s.escalationReason) + ")" :
                s.canSelfResolve ? "Owner can resolve" : "Independent resolver required") + "</div>" : "") +
            '<div class="sup-sub">' + (s.variants || []).length + " variants (" + escapeHtml(authors) + ")</div>" +
            "</button>"
          );
        })
        .join("");
      list.querySelectorAll("[data-node]").forEach((btn) => {
        btn.addEventListener("click", () => {
          selectedNodeId = btn.getAttribute("data-node");
          editorDirty = false;
          renderSuperpositions();
        });
      });
    }

    const cList = $("causal-conflict-list");
    if (!conflicts.length) {
      cList.innerHTML = '<p class="hint">No causal or assumption breaks.</p>';
    } else {
      cList.innerHTML = conflicts
        .map((c) => (
          '<div class="track-card">' +
          '<div class="mono"><strong>' + escapeHtml(c.patchId || "conflict") + "</strong></div>" +
          '<div class="hint">' + escapeHtml(c.reason || JSON.stringify(c)) + "</div>" +
          "</div>"
        ))
        .join("");
    }

    if (selectedNodeId && !sups.some((s) => s.nodeId === selectedNodeId)) {
      selectedNodeId = null;
    }
    if (!selectedNodeId && sups.length > 0) {
      selectedNodeId = sups[0].nodeId;
      editorDirty = false;
    }
    const sup = sups.find((s) => s.nodeId === selectedNodeId);
    $("sup-empty").classList.toggle("hidden", !!sup);
    $("sup-detail").classList.toggle("hidden", !sup);
    if (!sup) return;

    $("sup-title").textContent = sup.symbol;
    $("sup-meta").textContent = "NodeId: " + sup.nodeId + (sup.filePath ? "  |  File: " + sup.filePath : "");
    $("sup-lang").textContent = sup.language;
    $("sup-base-sig").textContent = "Contract: " + (sup.baseSignature || "(none)");
    $("sup-base-code").textContent = sup.baseCode || "";

    const media = /^resource:plugin\/(media|vector)\/1$/.test(sup.language);
    const editor = $("res-code");
    const parents = JSON.stringify(sup.variants.map(v => v.patchId));
    if (media && editor.dataset.parents !== parents) editorDirty = false;
    editor.dataset.parents = media ? parents : "";
    editor.readOnly = media;
    if (!editorDirty || !media) editor.dataset.take = media ? "1" : "";
    const choose = idx => {
      editor.dataset.take = media ? String(idx + 1) : "";
      editor.value = media ? "Use variant #" + (idx + 1) + " · " + sup.variants[idx].patchId : sup.variants[idx].renderedCode || "";
    };
    if (media) renderMediaReview($("media-review"), sup, apiFetch);
    else $("media-review").replaceChildren();
    const vContainer = $("sup-variants");
    vContainer.innerHTML = (sup.variants || [])
      .map((v, idx) => {
        const effects = [];
        if (v.hasEffectNet) effects.push('<span class="pill pill-danger">EffectNet</span>');
        if (v.hasEffectDb) effects.push('<span class="pill pill-warn">EffectDb</span>');
        const diffBadge = v.contractChanged
          ? '<span class="pill pill-warn">Contract Changed</span>'
          : '<span class="pill pill-muted">Body Only</span>';
        const witnessInfo = (v.witnesses || []).length
          ? '<div class="hint">Witnesses: ' + escapeHtml(v.witnesses.map((w) => w.id).join(", ")) + "</div>"
          : '<div class="hint">Witnesses: none</div>';
        return (
          '<div class="variant-card">' +
          '<div class="card-head compact">' +
          '<div><strong>Variant #' + (idx + 1) + '</strong> <span class="mono">' + escapeHtml(v.patchId) + "</span></div>" +
          '<button type="button" class="btn btn-sm" data-use-variant="' + idx + '">Use in Editor</button>' +
          "</div>" +
          '<div class="hint">Author: <code>' + escapeHtml(v.author) + "</code> &bull; Intent: " + escapeHtml(v.intent) + "</div>" +
          "<div>" + diffBadge + " " + effects.join(" ") + "</div>" +
          '<div class="sig-bar mono">' + escapeHtml(v.signature || "") + "</div>" +
          witnessInfo +
          (v.resourceSummary ? '<div class="resource-summary">' + escapeHtml(v.resourceSummary) + "</div>" : "") +
          '<pre class="code-block">' + escapeHtml(v.renderedCode || "") + "</pre>" +
          "</div>"
        );
      })
      .join("");

    vContainer.querySelectorAll("[data-use-variant]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.getAttribute("data-use-variant"));
        const variant = sup.variants[idx];
        if (variant) {
          choose(idx);
          editorDirty = true;
        }
      });
    });

    if (!editorDirty && sup.variants && sup.variants.length > 0) {
      choose(0);
    }
  }

  function renderAuditDag() {
    $("asset-leases").textContent = (state.advisoryLeases || []).filter(l => l.expiresAt * 1000 > Date.now())
      .map(l => "Leased " + l.path + " by " + l.holder + " until " + new Date(l.expiresAt * 1000).toLocaleString()).join(" · ");
    const entries = (state.auditLog && state.auditLog.entries) || [];
    const q = ($("dag-filter").value || "").trim().toLowerCase();
    const filtered = q
      ? entries.filter((e) => JSON.stringify(e).toLowerCase().includes(q))
      : entries;
    const tbody = $("dag-tbody");
    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="hint">No committed audit entries.</td></tr>';
      return;
    }
    tbody.innerHTML = filtered
      .slice()
      .reverse()
      .map((e) => {
        const sigPill = e.signatureVerified
          ? '<span class="pill pill-ok">ML-DSA-87 Verified</span>'
          : '<span class="pill pill-danger">Unverified</span>';
        const coPill = e.coSigned
          ? ' <span class="pill pill-accent">Co-Signed' + (e.cosignerId ? ": " + escapeHtml(e.cosignerId) : "") + "</span>"
          : "";
        const fin = e.excised ? "excised" : e.finality || "settled";
        const finCls = fin === "settled" ? "pill-ok" : fin === "excised" ? "pill-danger" : "pill-warn";
        return (
          "<tr>" +
          '<td class="mono">' + escapeHtml(e.index) + "</td>" +
          '<td class="mono">' + escapeHtml(e.patchId) + "</td>" +
          '<td class="mono">' + escapeHtml(e.author) + "</td>" +
          "<td>" + escapeHtml(e.intent) + (e.goalId ? ' <span class="pill pill-muted">' + escapeHtml(e.goalId) + "</span>" : "") + "</td>" +
          '<td class="mono">' + escapeHtml((e.parents || []).join(", ") || "root") + "</td>" +
          '<td class="mono">' + escapeHtml((e.mutatedNodes || []).join(", ")) +
          [...(e.resourceChanges || []), ...Object.values(e.resourceSummaries || {})].map((s) => '<div class="resource-summary">' + escapeHtml(s) + "</div>").join("") + "</td>" +
          "<td>" + sigPill + coPill + "</td>" +
          '<td><span class="pill ' + finCls + '">' + escapeHtml(fin) + "</span></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderNarrative() {
    const entries = (state.narrative && state.narrative.entries) || [];
    const goals = Object.keys((state.narrative && state.narrative.goals) || {});
    const sel = $("goal-select");
    const prev = sel.value;
    sel.innerHTML =
      '<option value="">All Goals (' + entries.length + ")</option>" +
      goals.map((g) => '<option value="' + escapeHtml(g) + '">' + escapeHtml(g) + "</option>").join("");
    if (prev && goals.includes(prev)) sel.value = prev;

    const chosen = sel.value;
    const shown = chosen ? entries.filter((e) => e.goalId === chosen) : entries;
    const tl = $("story-timeline");
    if (!shown.length) {
      tl.innerHTML = '<p class="hint">No narrative entries recorded yet. Attach <code>goalId</code> when landing patches.</p>';
      return;
    }
    tl.innerHTML = shown
      .map((e) => (
        '<div class="timeline-item">' +
        '<div><strong class="mono">' + escapeHtml(e.goalId) + "</strong> &bull; " +
        '<span class="mono">' + escapeHtml(e.frontier) + "</span> &bull; " +
        "<code>" + escapeHtml(e.actorId) + "</code> (" + escapeHtml(e.patchId) + ")</div>" +
        '<div class="hint">' + escapeHtml(e.summary) + "</div>" +
        "</div>"
      ))
      .join("");
  }

  function renderActors() {
    const actors = state.actors || [];
    const tbody = $("actors-tbody");
    if (!actors.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="hint">No actors registered.</td></tr>';
      return;
    }
    tbody.innerHTML = actors
      .map((a) => {
        const cap = a.capabilities || {};
        const status = a.revoked
          ? '<span class="pill pill-danger">Revoked</span>'
          : '<span class="pill pill-ok">Active</span>';
        const yn = (v) => (v ? '<span class="pill pill-ok">Yes</span>' : '<span class="pill pill-muted">No</span>');
        return (
          "<tr>" +
          '<td class="mono">' + escapeHtml(a.actorId) + "</td>" +
          "<td>" + escapeHtml(a.role) + "</td>" +
          "<td>" + status + "</td>" +
          "<td>" + yn(cap.canApproveProposals) + "</td>" +
          "<td>" + yn(cap.canApproveEffects) + "</td>" +
          '<td class="mono">' + escapeHtml((cap.canApproveTracks || []).join(", ") || "-") + "</td>" +
          "<td>" + yn(cap.canExciseActors) + "</td>" +
          '<td class="mono">' + escapeHtml((cap.allowedNodes || []).join(", ") || "-") + "</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function showBox(id, ok, obj) {
    const el = $(id);
    el.classList.remove("hidden", "result-ok", "result-err");
    el.classList.add(ok ? "result-ok" : "result-err");
    el.textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  }

  function parseOptionalJson(text) {
    const trimmed = (text || "").trim();
    if (!trimmed) return undefined;
    return JSON.parse(trimmed);
  }

  function openAuthDialog() {
    const dlg = $("auth-dialog");
    $("token-input").value = getToken();
    if (!dlg.open) dlg.showModal();
  }

  function bindEvents() {
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.dataset.tab));
    });
    $("refresh-btn").addEventListener("click", refreshState);
    $("dag-filter").addEventListener("input", renderAuditDag);
    $("goal-select").addEventListener("change", renderNarrative);
    $("res-code").addEventListener("input", () => { editorDirty = true; });

    $("auth-btn").addEventListener("click", openAuthDialog);
    $("token-cancel").addEventListener("click", () => $("auth-dialog").close());
    $("auth-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const val = $("token-input").value.trim();
      if (val) sessionStorage.setItem(TOKEN_KEY, val);
      else sessionStorage.removeItem(TOKEN_KEY);
      $("auth-dialog").close();
      sseAttempt = 0;
      sseLastEventId = null;
      refreshState();
      connectSse();
    });

    $("btn-check-res").addEventListener("click", async () => {
      if (!selectedNodeId) return;
      try {
        const body = {
          actorId: $("res-actor").value.trim() || "reviewer",
          nodeId: selectedNodeId,
          ...resolutionInput(),
          cosignerId: $("res-cosigner").value.trim() || undefined,
          cert: parseOptionalJson($("res-cert").value),
        };
        const res = await apiFetch(body.take ? "/api/ui/prepare-resolve" : "/api/ui/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        showBox("check-output", res.ok && res.body.ok === true, res.body);
      } catch (err) {
        showBox("check-output", false, err.message);
      }
    });

    $("btn-prepare-res").addEventListener("click", async () => {
      if (!selectedNodeId) return;
      try {
        const body = {
          actorId: $("res-actor").value.trim(),
          nodeId: selectedNodeId,
          ...resolutionInput(),
          rationale: $("res-rationale").value.trim() || "Resolve superposition",
          cosignerId: $("res-cosigner").value.trim() || undefined,
          cert: parseOptionalJson($("res-cert").value),
        };
        const res = await apiFetch("/api/ui/prepare-resolve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!res.ok || res.body.ok !== true) {
          showBox("check-output", false, res.body);
          return;
        }
        $("prepare-res-box").classList.remove("hidden");
        $("res-sign-cmd").textContent = res.body.signingCommand || "";
        const hasCosign = !!res.body.cosignSigningCommand;
        $("res-cosign-section").classList.toggle("hidden", !hasCosign);
        if (hasCosign) $("res-cosign-cmd").textContent = res.body.cosignSigningCommand;
      } catch (err) {
        showBox("check-output", false, err.message);
      }
    });

    $("btn-submit-res").addEventListener("click", async () => {
      if (!selectedNodeId) return;
      try {
        const body = {
          kind: "resolve_superposition",
          actorId: $("res-actor").value.trim(),
          nodeId: selectedNodeId,
          ...resolutionInput(),
          rationale: $("res-rationale").value.trim() || "Resolve superposition",
          clientSignature: $("res-signature").value.trim(),
          cosignerId: $("res-cosigner").value.trim() || undefined,
          cosignature: $("res-cosignature").value.trim() || undefined,
          cert: parseOptionalJson($("res-cert").value),
        };
        const res = await apiFetch("/api/ui/submit-signed", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        showBox("submit-res-output", res.ok && res.body.ok === true, res.body);
        if (res.ok && res.body.ok === true) {
          editorDirty = false;
          $("res-signature").value = "";
          $("res-cosignature").value = "";
          await refreshState();
        }
      } catch (err) {
        showBox("submit-res-output", false, err.message);
      }
    });

    $("btn-taint-preview").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/ui/taint-preview", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ actorId: $("excise-target").value.trim(), requesterId: $("excise-requester").value.trim(), prepareOnly: true }),
        });
        showBox("taint-output", res.ok, res.body);
        if (res.ok) {
          lastPreparedExcise = { nonce: res.body.nonce, timestamp: res.body.timestamp, preview: true };
          $("excise-sign-box").classList.remove("hidden");
          $("excise-sign-cmd").textContent = res.body.signingCommand;
        }
      } catch (err) {
        showBox("taint-output", false, err.message);
      }
    });

    $("btn-prepare-excise").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/ui/prepare-approve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            kind: "excise_actor",
            badActorId: $("excise-target").value.trim(),
            requesterId: $("excise-requester").value.trim(),
          }),
        });
        if (!res.ok || res.body.ok !== true) {
          showBox("taint-output", false, res.body);
          return;
        }
        showBox("taint-output", true, res.body.partition || res.body);
        lastPreparedExcise = {
          nonce: res.body.nonce,
          timestamp: res.body.timestamp,
        };
        $("excise-sign-box").classList.remove("hidden");
        $("excise-sign-cmd").textContent = res.body.signingCommand || "";
      } catch (err) {
        showBox("taint-output", false, err.message);
      }
    });

    $("btn-submit-excise").addEventListener("click", async () => {
      try {
        const preview = lastPreparedExcise?.preview;
        const res = await apiFetch(preview ? "/api/ui/taint-preview" : "/api/ui/submit-signed", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            kind: "excise_actor",
            badActorId: $("excise-target").value.trim(),
            requesterId: $("excise-requester").value.trim(),
            actorId: $("excise-target").value.trim(),
            signature: $("excise-sig").value.trim(),
            nonce: lastPreparedExcise && lastPreparedExcise.nonce,
            timestamp: lastPreparedExcise && lastPreparedExcise.timestamp,
          }),
        });
        showBox("excise-result", res.ok && res.body.ok === true, res.body);
        if (res.ok) {
          lastPreparedExcise = null;
          await refreshState();
        }
      } catch (err) {
        showBox("excise-result", false, err.message);
      }
    });

    $("btn-prepare-apr").addEventListener("click", async () => {
      try {
        const kind = $("apr-kind").value;
        const payload =
          kind === "proposal_approve"
            ? {
                kind,
                slug: $("apr-slug").value.trim(),
                expectedRevision: state.tracks.proposals.find(p => p.slug === $("apr-slug").value.trim())?.revision || 1,
                approverId: $("apr-actor").value.trim(),
                targetTrack: $("apr-track").value,
                approverCert: parseOptionalJson($("apr-cert").value),
              }
            : {
                kind,
                slug: $("apr-slug").value.trim(),
                actorId: $("apr-actor").value.trim(),
                toTrack: $("apr-track").value,
                cert: parseOptionalJson($("apr-cert").value),
              };
        const res = await apiFetch("/api/ui/prepare-approve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!res.ok || res.body.ok !== true) {
          $("apr-sign-box").classList.remove("hidden");
          showBox("apr-result", false, res.body);
          return;
        }
        lastPreparedApr = {
          kind,
          expectedRevision: payload.expectedRevision,
          nonce: res.body.nonce,
          timestamp: res.body.timestamp,
        };
        $("apr-sign-box").classList.remove("hidden");
        $("apr-sign-cmd").textContent = res.body.signingCommand || "";
        $("apr-result").classList.add("hidden");
      } catch (err) {
        $("apr-sign-box").classList.remove("hidden");
        showBox("apr-result", false, err.message);
      }
    });

    $("btn-submit-apr").addEventListener("click", async () => {
      try {
        const kind = $("apr-kind").value;
        const nonce = lastPreparedApr && lastPreparedApr.kind === kind ? lastPreparedApr.nonce : undefined;
        const timestamp = lastPreparedApr && lastPreparedApr.kind === kind ? lastPreparedApr.timestamp : undefined;
        const payload =
          kind === "proposal_approve"
            ? {
                kind,
                slug: $("apr-slug").value.trim(),
                approverId: $("apr-actor").value.trim(),
                expectedRevision: lastPreparedApr?.expectedRevision,
                approverSignature: $("apr-sig").value.trim(),
                targetTrack: $("apr-track").value,
                approverCert: parseOptionalJson($("apr-cert").value),
                nonce,
                timestamp,
              }
            : {
                kind,
                slug: $("apr-slug").value.trim(),
                actorId: $("apr-actor").value.trim(),
                toTrack: $("apr-track").value,
                signature: $("apr-sig").value.trim(),
                cert: parseOptionalJson($("apr-cert").value),
                nonce,
                timestamp,
              };
        const res = await apiFetch("/api/ui/submit-signed", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        showBox("apr-result", res.ok && res.body.ok === true, res.body);
        if (res.ok && res.body.ok === true) {
          lastPreparedApr = null;
          $("apr-sig").value = "";
          await refreshState();
        }
      } catch (err) {
        showBox("apr-result", false, err.message);
      }
    });

    $("btn-prepare-cos").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/ui/prepare-approve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            kind: "effect_cosign",
            actorId: $("cos-author").value.trim(),
            cosignerId: $("cos-cosigner").value.trim(),
            symbol: $("cos-symbol").value.trim(),
            targetTrack: $("cos-track").value,
            code: $("cos-code").value,
          }),
        });
        if (!res.ok || res.body.ok !== true) {
          $("cos-sign-box").classList.remove("hidden");
          showBox("cos-result", false, res.body);
          return;
        }
        $("cos-sign-box").classList.remove("hidden");
        $("cos-author-cmd").textContent = res.body.signingCommand || "";
        $("cos-cosigner-cmd").textContent = res.body.cosignSigningCommand || "";
        $("cos-result").classList.add("hidden");
      } catch (err) {
        $("cos-sign-box").classList.remove("hidden");
        showBox("cos-result", false, err.message);
      }
    });

    $("btn-submit-cos").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/ui/submit-signed", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            kind: "land_cosigned",
            actorId: $("cos-author").value.trim(),
            cosignerId: $("cos-cosigner").value.trim(),
            symbol: $("cos-symbol").value.trim(),
            targetTrack: $("cos-track").value,
            code: $("cos-code").value,
            clientSignature: $("cos-author-sig").value.trim(),
            cosignature: $("cos-cosigner-sig").value.trim(),
          }),
        });
        showBox("cos-result", res.ok && res.body.ok === true, res.body);
        if (res.ok && res.body.ok === true) {
          $("cos-author-sig").value = "";
          $("cos-cosigner-sig").value = "";
          await refreshState();
        }
      } catch (err) {
        showBox("cos-result", false, err.message);
      }
    });
  }

  initFromHash();
  bindEvents();
  refreshState();
  connectSse();
})();
