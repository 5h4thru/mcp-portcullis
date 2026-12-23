// Portcullis Approval Console — Client App
// Uses Firebase Auth (signInWithPopup) for human-only verification against /api/*.

const state = {
  auth: null,
  currentUser: null,
  idToken: null,
  firebaseConfig: null,
  activeTab: "approvals",
  pollTimer: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function showAuthNotice(html) {
  const el = $("authNotice");
  if (!html) {
    el.classList.add("hidden");
    el.innerHTML = "";
    return;
  }
  el.innerHTML = html;
  el.classList.remove("hidden");
}

async function apiFetch(path, options = {}) {
  if (!state.idToken) {
    throw new Error("Please sign in with Google first.");
  }
  const headers = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${state.idToken}`,
    ...(options.headers || {}),
  };
  const res = await fetch(path, { ...options, headers });
  if (res.status === 401 && state.currentUser) {
    // Refresh Firebase ID token once on expiry
    state.idToken = await state.currentUser.getIdToken(true);
    const retry = await fetch(path, {
      ...options,
      headers: { ...headers, Authorization: `Bearer ${state.idToken}` },
    });
    const retryJson = await retry.json().catch(() => ({}));
    if (!retry.ok) {
      throw new Error(retryJson.message || retryJson.error || `HTTP ${retry.status}`);
    }
    return retryJson;
  }
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(json.message || json.error || `HTTP ${res.status}`);
  }
  return json;
}

// --- Firebase Auth Initialization (signInWithPopup + 127.0.0.1 guard) ---
async function initAuth() {
  const cfgRes = await fetch("/api/public-config");
  const cfg = await cfgRes.json();
  state.firebaseConfig = cfg.firebaseConfig || null;

  if (!state.firebaseConfig || !state.firebaseConfig.apiKey) {
    showAuthNotice(
      "Google Sign-In configuration is not attached to this instance yet. Complete Web App setup to enable Console sign-in.",
    );
    return;
  }

  const [{ initializeApp }, { getAuth, GoogleAuthProvider, onAuthStateChanged, signInWithPopup, signOut }] =
    await Promise.all([
      import("https://www.gstatic.com/firebasejs/11.4.0/firebase-app.js"),
      import("https://www.gstatic.com/firebasejs/11.4.0/firebase-auth.js"),
    ]);

  const app = initializeApp(state.firebaseConfig);
  const auth = getAuth(app);
  state.auth = auth;

  const triggerSignIn = async () => {
    const standaloneUrl = new URL(window.location.href);
    if (standaloneUrl.hostname === "127.0.0.1") {
      standaloneUrl.hostname = "localhost";
      window.location.replace(standaloneUrl.toString());
      return;
    }

    if (window.self !== window.top) {
      showAuthNotice(
        `Embedded preview frames block Google Sign-In popups. <a href="${escapeHtml(standaloneUrl.toString())}" target="_blank" rel="noopener noreferrer">Open in Browser to Sign In</a>`,
      );
      return;
    }

    try {
      showAuthNotice("");
      await signInWithPopup(auth, new GoogleAuthProvider());
    } catch (err) {
      const code = err?.code || "";
      if (
        code === "auth/popup-blocked" ||
        code === "auth/popup-closed-by-user" ||
        code === "auth/cancelled-popup-request" ||
        code === "auth/unauthorized-domain"
      ) {
        showAuthNotice(
          `Sign-in popup could not complete (${escapeHtml(code)}). <a href="${escapeHtml(standaloneUrl.toString())}" target="_blank" rel="noopener noreferrer">Open in Browser to Sign In</a>`,
        );
      } else {
        showAuthNotice(`Sign-in error: ${escapeHtml(err?.message || String(err))}`);
      }
    }
  };

  $("signInBtn").addEventListener("click", triggerSignIn);
  $("heroSignInBtn").addEventListener("click", triggerSignIn);
  $("signOutBtn").addEventListener("click", async () => {
    await signOut(auth);
  });

  onAuthStateChanged(auth, async (user) => {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }

    state.currentUser = user;
    if (!user) {
      state.idToken = null;
      $("connectionDot").classList.remove("online");
      $("userLabel").textContent = "Not signed in";
      $("signInBtn").classList.remove("hidden");
      $("signOutBtn").classList.add("hidden");
      $("signedOutHero").classList.remove("hidden");
      return;
    }

    state.idToken = await user.getIdToken();
    $("connectionDot").classList.add("online");
    $("userLabel").textContent = user.email || "Signed in";
    $("signInBtn").classList.add("hidden");
    $("signOutBtn").classList.remove("hidden");
    $("signedOutHero").classList.add("hidden");

    try {
      await refreshAll();
      state.pollTimer = setInterval(() => {
        void refreshApprovals();
      }, 4000);
    } catch (err) {
      showAuthNotice(`Access denied or server error: ${escapeHtml(err.message)}`);
    }
  });
}

// --- Tab Switching ---
function initTabs() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      state.activeTab = target;
      document.querySelectorAll(".tab").forEach((b) => {
        const active = b.getAttribute("data-tab") === target;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".panel").forEach((p) => {
        p.classList.toggle("hidden", p.id !== `tab-${target}`);
      });
      if (state.idToken) {
        if (target === "approvals") void refreshApprovals();
        if (target === "pins") void refreshPins();
        if (target === "playground") void refreshDemoToggles();
        if (target === "servers") void refreshServers();
        if (target === "ledger") void refreshLedger();
      }
    });
  });

  // Honor ?tab=pins or ?ticket=<id> deep links
  const params = new URLSearchParams(window.location.search);
  const tabParam = params.get("tab");
  if (tabParam) {
    const match = document.querySelector(`.tab[data-tab="${CSS.escape(tabParam)}"]`);
    if (match) match.click();
  }
}

async function refreshAll() {
  await Promise.all([
    refreshApprovals(),
    refreshServers(),
    refreshPins(),
    refreshDemoToggles(),
    refreshLedger(),
  ]);
}

// --- Approvals ---
async function refreshApprovals() {
  if (!state.idToken) return;
  const data = await apiFetch("/api/approvals");
  const tickets = data.tickets || [];
  const pendingCount = tickets.filter((t) => t.status === "pending").length;
  $("pendingBadge").textContent = String(pendingCount);

  const container = $("approvalsList");
  if (tickets.length === 0) {
    container.innerHTML =
      '<div class="empty-state">No approval tickets yet. Trigger <code>transfer_funds</code> in the Attack Playground or via an AI client.</div>';
    return;
  }

  const showExposed = $("showExposedToggle").checked;
  container.innerHTML = tickets
    .map((t) => {
      const statusBadge =
        t.status === "pending"
          ? "badge-amber"
          : t.status === "approved" || t.status === "consumed"
            ? "badge-green"
            : "badge-red";
      const argsDisplay = showExposed ? t.argsExposedView : t.argsCanonical;
      const unicodeHtml =
        t.unicodeFindings && t.unicodeFindings.length > 0
          ? `<div class="unicode-alert"><strong>Hidden Unicode Warning:</strong> ${escapeHtml(
              t.unicodeFindings.map((f) => f.message).join("; "),
            )}</div>`
          : "";
      const actionsHtml =
        t.status === "pending"
          ? `<div class="action-row">
              <button class="btn btn-green" data-approve="${escapeHtml(t.ticketId)}">Approve Once</button>
              <button class="btn btn-danger" data-deny="${escapeHtml(t.ticketId)}">Deny</button>
            </div>`
          : "";

      return `
        <article class="ticket-card ${escapeHtml(t.status)}">
          <div class="card-top">
            <div>
              <strong><code>${escapeHtml(t.serverSlug)} / ${escapeHtml(t.toolName)}</code></strong>
              <span class="badge ${statusBadge}">${escapeHtml(t.status)}</span>
            </div>
            <span class="muted">Ticket <code>${escapeHtml(t.ticketId.slice(0, 8))}</code></span>
          </div>
          <div class="meta-row">
            <span>Requested by: <strong>${escapeHtml(t.requestedByEmail)}</strong></span>
            <span>Client: <code>${escapeHtml(t.clientId)}</code></span>
            <span>Expires: ${escapeHtml(new Date(t.expiresAt).toLocaleTimeString())}</span>
          </div>
          <p class="muted">${escapeHtml(t.riskReason)}</p>
          ${unicodeHtml}
          <div class="code-box">
            <div class="code-box-header">
              <span>${showExposed ? "Exposed Codepoint View" : "Human-Rendered Arguments"}</span>
              <code>${escapeHtml(t.argsHash.slice(0, 22))}…</code>
            </div>
            <pre>${escapeHtml(argsDisplay)}</pre>
          </div>
          ${actionsHtml}
        </article>`;
    })
    .join("");

  container.querySelectorAll("[data-approve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      await apiFetch(`/api/approvals/${btn.getAttribute("data-approve")}/approve`, {
        method: "POST",
      });
      await Promise.all([refreshApprovals(), refreshLedger()]);
    });
  });

  container.querySelectorAll("[data-deny]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      await apiFetch(`/api/approvals/${btn.getAttribute("data-deny")}/deny`, {
        method: "POST",
      });
      await Promise.all([refreshApprovals(), refreshLedger()]);
    });
  });
}

// --- Tool Pins & Visual Diff ---
async function refreshPins() {
  if (!state.idToken) return;
  const slug = $("pinServerSelect").value || "demo-bank";
  const data = await apiFetch(`/api/servers/${encodeURIComponent(slug)}/pins`);
  const pins = data.pins || [];

  const quarantinedCount = pins.filter((p) => p.status === "quarantined").length;
  $("quarantineBadge").textContent = String(quarantinedCount);
  $("quarantineBadge").classList.toggle("hidden", quarantinedCount === 0);

  const container = $("pinsList");
  if (pins.length === 0) {
    container.innerHTML =
      '<div class="empty-state">No tools pinned yet for this server. Run <code>tools/list</code> in the Attack Playground first.</div>';
    return;
  }

  container.innerHTML = pins
    .map((p) => {
      const isQuarantined = p.status === "quarantined";
      const badgeClass = isQuarantined ? "badge-red" : "badge-green";
      const hasBlockingUnicode = (p.unicodeFindings || []).some(
        (f) => f.severity === "block",
      );

      const unicodeHtml =
        p.unicodeFindings && p.unicodeFindings.length > 0
          ? `<div class="unicode-alert">
              <strong>Invisible Unicode Concealment Detected:</strong><br/>
              ${p.unicodeFindings.map((f) => escapeHtml(f.message)).join("<br/>")}
            </div>`
          : "";

      const diffHtml =
        isQuarantined && p.diff
          ? `<div class="diff-grid">
              <div class="diff-old">
                <strong>Pinned Description</strong>
                <p>${escapeHtml(p.diff.previousDescription)}</p>
              </div>
              <div class="diff-new">
                <strong>Latest Upstream Description</strong>
                <p>${escapeHtml(p.diff.latestDescription)}</p>
                ${
                  p.diff.schemaAddedProperties?.length
                    ? `<p><strong>+ Added params:</strong> <code>${escapeHtml(p.diff.schemaAddedProperties.join(", "))}</code></p>`
                    : ""
                }
              </div>
            </div>`
          : "";

      const repinBtn = isQuarantined
        ? `<div class="action-row">
            <button class="btn btn-amber" data-repin="${escapeHtml(p.toolName)}" ${
              hasBlockingUnicode ? "disabled" : ""
            }>
              ${hasBlockingUnicode ? "Remove Hidden Unicode Before Re-Pin" : "Approve Diff & Re-Pin Tool"}
            </button>
          </div>`
        : "";

      return `
        <article class="pin-card ${escapeHtml(p.status)}">
          <div class="card-top">
            <div>
              <strong><code>${escapeHtml(p.toolName)}</code></strong>
              <span class="badge ${badgeClass}">${escapeHtml(p.status)}</span>
              ${p.quarantineReason ? `<span class="badge badge-red">${escapeHtml(p.quarantineReason)}</span>` : ""}
            </div>
            <code class="muted">${escapeHtml(p.schemaHash.slice(0, 24))}…</code>
          </div>
          <p class="muted">${escapeHtml(p.approvedSnapshot?.description || "")}</p>
          ${unicodeHtml}
          ${diffHtml}
          ${repinBtn}
        </article>`;
    })
    .join("");

  container.querySelectorAll("[data-repin]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const toolName = btn.getAttribute("data-repin");
      await apiFetch(
        `/api/servers/${encodeURIComponent(slug)}/pins/${encodeURIComponent(toolName)}/repin`,
        { method: "POST" },
      );
      await Promise.all([refreshPins(), refreshLedger()]);
    });
  });
}

// --- Attack Playground ---
async function refreshDemoToggles() {
  if (!state.idToken) return;
  try {
    const data = await apiFetch("/api/demo/attacks");
    const t = data.toggles || {};
    $("toggleRugPull").checked = Boolean(t.simulateRugPull);
    $("toggleHiddenUnicode").checked = Boolean(t.injectHiddenUnicode);
    $("toggleLeakSecret").checked = Boolean(t.leakMockAwsKey);
  } catch {
    // Demo may be disabled in production
  }
}

async function saveDemoToggles() {
  if (!state.idToken) return;
  await apiFetch("/api/demo/attacks", {
    method: "PUT",
    body: JSON.stringify({
      simulateRugPull: $("toggleRugPull").checked,
      injectHiddenUnicode: $("toggleHiddenUnicode").checked,
      leakMockAwsKey: $("toggleLeakSecret").checked,
    }),
  });
}

async function runSimulation(action) {
  const out = $("simOutput");
  const badge = $("simStatusBadge");
  badge.textContent = "Running…";
  badge.className = "badge badge-amber";
  try {
    const data = await apiFetch("/api/demo/simulate", {
      method: "POST",
      body: JSON.stringify({ action }),
    });
    out.textContent = JSON.stringify(data.response, null, 2);
    const isErr = Boolean(data.response?.result?.isError || data.response?.error);
    badge.textContent = isErr ? "Blocked / Gated" : "Allowed";
    badge.className = `badge ${isErr ? "badge-amber" : "badge-green"}`;
    await Promise.all([refreshApprovals(), refreshPins(), refreshLedger()]);
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
    badge.textContent = "Error";
    badge.className = "badge badge-red";
  }
}

// --- Servers & Policies ---
async function refreshServers() {
  if (!state.idToken) return;
  const data = await apiFetch("/api/servers");
  const servers = data.servers || [];

  const optionsHtml = servers
    .map((s) => `<option value="${escapeHtml(s.slug)}">${escapeHtml(s.slug)}</option>`)
    .join("");
  if (optionsHtml) {
    const prevPin = $("pinServerSelect").value;
    const prevPol = $("policyServerSelect").value;
    $("pinServerSelect").innerHTML = optionsHtml;
    $("policyServerSelect").innerHTML = optionsHtml;
    if (servers.some((s) => s.slug === prevPin)) $("pinServerSelect").value = prevPin;
    if (servers.some((s) => s.slug === prevPol)) $("policyServerSelect").value = prevPol;
  }

  $("serversList").innerHTML = servers
    .map(
      (s) => `
      <div class="server-card">
        <div class="card-top">
          <strong>${escapeHtml(s.name)}</strong>
          <span class="badge ${s.kind === "demo" ? "badge-amber" : "badge-green"}">${escapeHtml(s.kind)}</span>
        </div>
        <div class="meta-row">
          <span>Gateway URL: <code>${escapeHtml(s.mcpEndpoint)}</code></span>
        </div>
      </div>`,
    )
    .join("");

  await loadPolicy();
}

async function loadPolicy() {
  if (!state.idToken) return;
  const slug = $("policyServerSelect").value || "demo-bank";
  try {
    const data = await apiFetch(`/api/servers/${encodeURIComponent(slug)}/policy`);
    $("policyEditor").value = JSON.stringify(data.policy, null, 2);
    $("policyFeedback").textContent = "";
  } catch (err) {
    $("policyFeedback").textContent = `Could not load policy: ${err.message}`;
  }
}

async function savePolicy() {
  const slug = $("policyServerSelect").value || "demo-bank";
  try {
    const parsed = JSON.parse($("policyEditor").value);
    const data = await apiFetch(`/api/servers/${encodeURIComponent(slug)}/policy`, {
      method: "PUT",
      body: JSON.stringify(parsed),
    });
    $("policyEditor").value = JSON.stringify(data.policy, null, 2);
    $("policyFeedback").textContent = "Policy saved and validated.";
  } catch (err) {
    $("policyFeedback").textContent = `Save failed: ${err.message}`;
  }
}

// --- Audit Ledger ---
async function refreshLedger() {
  if (!state.idToken) return;
  const data = await apiFetch("/api/ledger?limit=100");
  const entries = (data.entries || []).slice().reverse();
  const tbody = $("ledgerBody");

  if (entries.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="7" class="empty-cell">No audit events recorded yet.</td></tr>';
    return;
  }

  tbody.innerHTML = entries
    .map((e) => {
      const cls =
        e.decision === "executed" || e.decision === "approved" || e.decision === "allow"
          ? "badge-green"
          : e.decision === "pending_approval"
            ? "badge-amber"
            : "badge-red";
      return `
        <tr>
          <td><code>${escapeHtml(e.seq)}</code></td>
          <td>${escapeHtml(new Date(e.timestamp).toLocaleTimeString())}</td>
          <td><code>${escapeHtml(e.serverSlug)}/${escapeHtml(e.toolName)}</code></td>
          <td>${escapeHtml(e.actorEmail)}</td>
          <td><span class="badge ${cls}">${escapeHtml(e.decision)}</span></td>
          <td><code>${escapeHtml(e.reasonCode)}</code></td>
          <td><code>${escapeHtml(e.entryHash.slice(7, 17))}…</code></td>
        </tr>`;
    })
    .join("");
}

async function verifyChain() {
  const badge = $("ledgerVerifyBadge");
  try {
    const data = await apiFetch("/api/ledger/verify");
    const v = data.verification;
    if (v.valid) {
      badge.textContent = `Chain Valid (${v.verifiedCount} entries)`;
      badge.className = "badge badge-green";
    } else {
      badge.textContent = `TAMPERED at #${v.brokenAtSeq}`;
      badge.className = "badge badge-red";
    }
  } catch (err) {
    badge.textContent = `Error: ${err.message}`;
    badge.className = "badge badge-red";
  }
}

async function exportLedger() {
  const data = await apiFetch("/api/ledger/export");
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "portcullis-audit-ledger.json";
  a.click();
  URL.revokeObjectURL(url);
}

// --- Event Wiring ---
function wireEvents() {
  $("refreshApprovalsBtn").addEventListener("click", () => void refreshApprovals());
  $("showExposedToggle").addEventListener("change", () => void refreshApprovals());
  $("refreshPinsBtn").addEventListener("click", () => void refreshPins());
  $("pinServerSelect").addEventListener("change", () => void refreshPins());

  ["toggleRugPull", "toggleHiddenUnicode", "toggleLeakSecret"].forEach((id) => {
    $(id).addEventListener("change", () => void saveDemoToggles());
  });

  document.querySelectorAll("[data-sim]").forEach((btn) => {
    btn.addEventListener("click", () => void runSimulation(btn.getAttribute("data-sim")));
  });

  $("registerServerForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const feedback = $("serverFormFeedback");
    try {
      const res = await apiFetch("/api/servers", {
        method: "POST",
        body: JSON.stringify({
          slug: $("srvSlug").value.trim(),
          name: $("srvName").value.trim(),
          upstreamUrl: $("srvUrl").value.trim(),
        }),
      });
      feedback.textContent = `Registered! Connect clients to ${res.mcpEndpoint}`;
      $("registerServerForm").reset();
      await refreshServers();
    } catch (err) {
      feedback.textContent = `Rejected: ${err.message}`;
    }
  });

  $("loadPolicyBtn").addEventListener("click", () => void loadPolicy());
  $("savePolicyBtn").addEventListener("click", () => void savePolicy());
  $("verifyLedgerBtn").addEventListener("click", () => void verifyChain());
  $("exportLedgerBtn").addEventListener("click", () => void exportLedger());
}

initTabs();
wireEvents();
void initAuth();
