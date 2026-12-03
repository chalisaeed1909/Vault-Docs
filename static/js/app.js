/* Vault-Docs Frontend SPA Controller */

const state = {
  csrfToken: null,
  user: null,
  keys: null, // { encPrivKey, signPrivKey, encPrivDer, signPrivDer }
  pendingKek: null,
  pendingMfaChallenge: null,
  documents: [],
  directory: [],
  activeDoc: null,
  activeDocPlainBytes: null,
  activeShareDoc: null,
};

function $(id) {
  return document.getElementById(id);
}

function toast(msg, type = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${type === "error" ? "toast-error" : "toast-ok"}`;
  el.textContent = msg;
  $("toast-area").appendChild(el);
  setTimeout(() => el.remove(), 4800);
}

async function apiFetch(url, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (state.csrfToken && options.method && !["GET", "HEAD"].includes(options.method.toUpperCase())) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.json);
    delete options.json;
  }
  const resp = await fetch(url, { ...options, headers, credentials: "same-origin" });
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const data = await resp.json();
      msg = data.detail || msg;
    } catch (_) {}
    throw new Error(msg);
  }
  const ct = resp.headers.get("content-type") || "";
  if (ct.includes("application/json")) return resp.json();
  return new Uint8Array(await resp.arrayBuffer());
}

function showModal(id) {
  $(id).classList.remove("hidden");
}

function hideModal(id) {
  $(id).classList.add("hidden");
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/* ==================== SHARE LINK VIEW ==================== */

async function handleShareLinkPage(token) {
  $("auth-view").classList.add("hidden");
  $("dashboard-view").classList.add("hidden");
  $("share-view").classList.remove("hidden");

  const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const linkKey = hashParams.get("key");
  const statusEl = $("share-status");

  if (!linkKey) {
    statusEl.textContent = "Missing #key fragment in URL. Cannot decrypt document.";
    statusEl.classList.add("status-err");
    return;
  }

  try {
    const payload = await apiFetch(`/api/share-links/${encodeURIComponent(token)}/payload`);
    const blobBytes = VaultCrypto.base64ToBytes(payload.ciphertext_b64);
    const actualSha = await VaultCrypto.sha256Hex(blobBytes);
    if (actualSha !== payload.ciphertext_sha256) {
      throw new Error("Ciphertext SHA-256 verification failed!");
    }
    const sigOk = await VaultCrypto.verifyDocumentSignatureClient(
      payload.signer_public_sign_key_jwk,
      payload.doc_id,
      payload.version,
      payload.ciphertext_sha256,
      payload.metadata_sha256,
      payload.signature_b64
    );
    if (!sigOk) {
      throw new Error("Author ECDSA digital signature failed verification!");
    }

    const dek = await VaultCrypto.unwrapDekFromShareLink(linkKey, payload.wrapped_dek_by_link);
    const meta = await VaultCrypto.decryptMetadata(
      dek,
      payload.doc_id,
      payload.version,
      payload.encrypted_metadata
    );
    const plainBytes = await VaultCrypto.decryptBlobBytes(dek, payload.doc_id, payload.version, blobBytes);

    statusEl.textContent = "Document decrypted locally and verified (AES-256-GCM + ECDSA P-256).";
    statusEl.classList.add("status-ok");
    $("share-result").classList.remove("hidden");
    $("share-doc-title").textContent = meta.title;
    $("share-doc-filename").textContent = meta.filename;
    $("share-remaining").textContent = String(payload.remaining_downloads);

    if ((meta.mime_type || "").startsWith("text/") || meta.filename.endsWith(".txt") || meta.filename.endsWith(".md")) {
      $("share-preview").textContent = VaultCrypto.decoder.decode(plainBytes);
      $("share-preview").classList.remove("hidden");
    }

    $("btn-share-download").onclick = () => triggerDownload(plainBytes, meta.filename, meta.mime_type);
  } catch (err) {
    statusEl.textContent = `Access Denied or Verification Failed: ${err.message}`;
    statusEl.classList.add("status-err");
  }
}

function triggerDownload(bytes, filename, mimeType) {
  const blob = new Blob([bytes], { type: mimeType || "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || "document.bin";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ==================== AUTH FLOW ==================== */

async function enterDashboard(sessionResp) {
  state.csrfToken = sessionResp.csrf_token;
  state.user = sessionResp.user;
  state.keys = await VaultCrypto.unlockPrivateBundle(
    state.user.username,
    state.pendingKek,
    state.user.encrypted_private_bundle
  );

  $("auth-view").classList.add("hidden");
  $("dashboard-view").classList.remove("hidden");
  $("topbar-user").classList.remove("hidden");
  $("user-display").textContent = `${state.user.full_name} (@${state.user.username})`;
  $("role-pill").textContent = state.user.role.toUpperCase();
  $("role-pill").className = `pill ${state.user.role === "admin" ? "pill-amber" : "pill-blue"}`;

  if (state.user.role === "admin") {
    $("admin-section").classList.remove("hidden");
    await refreshAdminConsole();
  } else {
    $("admin-section").classList.add("hidden");
  }

  await refreshDirectory();
  await refreshDocuments();
}

async function handleLogin(username, password) {
  const pre = await apiFetch("/api/auth/prelogin", { method: "POST", json: { username } });
  const { authSecret, kek } = await VaultCrypto.deriveClientSecrets(password, pre.kdf_salt_b64);
  state.pendingKek = kek;

  const res = await apiFetch("/api/auth/login", {
    method: "POST",
    json: { username, auth_secret: authSecret },
  });

  if (res.mfa_required) {
    state.pendingMfaChallenge = res.challenge_token;
    $("login-form").classList.add("hidden");
    $("mfa-form").classList.remove("hidden");
    $("mfa-code").value = "";
    toast("MFA required. Enter TOTP or recovery code.");
    return;
  }

  await enterDashboard(res);
  toast(`Signed in and unlocked E2EE keys for @${state.user.username}`);
}

/* ==================== DOCUMENTS & CRYPTO ==================== */

async function refreshDirectory() {
  const res = await apiFetch("/api/users/directory");
  state.directory = res.users || [];
}

async function refreshDocuments() {
  const res = await apiFetch("/api/documents");
  const docs = res.documents || [];
  const enriched = [];

  for (const d of docs) {
    let meta = { title: `[Doc ${d.doc_id.slice(0, 8)}]`, filename: "encrypted.bin", mime_type: "application/octet-stream", notes: "" };
    let dek = null;
    try {
      dek = await VaultCrypto.unwrapDekWithPrivateKey(state.keys.encPrivKey, d.wrapped_dek_b64);
      meta = await VaultCrypto.decryptMetadata(dek, d.doc_id, d.version, d.encrypted_metadata);
    } catch (err) {
      meta.title = `[Key Unlock Error: ${err.message}]`;
    }
    enriched.push({ ...d, meta, dek });
  }

  state.documents = enriched;
  renderDocuments();
}

function renderDocuments() {
  const container = $("docs-container");
  if (!state.documents.length) {
    container.innerHTML = `<div class="status-box">No accessible documents yet. Upload one or ask an owner to share with you.</div>`;
    return;
  }
  container.innerHTML = "";

  for (const doc of state.documents) {
    const permClass =
      doc.permission === "owner" ? "pill-green" : doc.permission === "editor" ? "pill-blue" : "pill-amber";
    const item = document.createElement("div");
    item.className = "doc-item";
    item.innerHTML = `
      <div>
        <div class="doc-title">${escapeHtml(doc.meta.title)}</div>
        <div class="doc-sub">
          <span class="pill ${permClass}">${escapeHtml(doc.permission)}</span>
          &middot; File: <code>${escapeHtml(doc.meta.filename)}</code>
          &middot; v${doc.version} &middot; ${doc.size_bytes} B
          &middot; Owner: @${escapeHtml(doc.owner_username)}
        </div>
        <div class="doc-sub">ID: <code>${doc.doc_id}</code></div>
      </div>
      <div class="btn-row">
        <button class="btn btn-primary btn-sm btn-open-doc" data-id="${doc.doc_id}">Inspect / Decrypt</button>
        ${doc.permission === "owner" ? `<button class="btn btn-secondary btn-sm btn-share-doc" data-id="${doc.doc_id}">Share / Revoke</button>` : ""}
        ${doc.permission === "owner" ? `<button class="btn btn-danger btn-sm btn-del-doc" data-id="${doc.doc_id}">Delete</button>` : ""}
      </div>
    `;
    container.appendChild(item);
  }

  container.querySelectorAll(".btn-open-doc").forEach((btn) =>
    btn.addEventListener("click", () => openDocumentViewer(btn.dataset.id))
  );
  container.querySelectorAll(".btn-share-doc").forEach((btn) =>
    btn.addEventListener("click", () => openShareModal(btn.dataset.id))
  );
  container.querySelectorAll(".btn-del-doc").forEach((btn) =>
    btn.addEventListener("click", () => deleteDocument(btn.dataset.id))
  );
}

async function openDocumentViewer(docId) {
  const doc = state.documents.find((d) => d.doc_id === docId);
  if (!doc) return;
  try {
    const metaResp = await apiFetch(`/api/documents/${docId}`);
    const blobBytes = await apiFetch(`/api/documents/${docId}/blob`);
    const actualSha = await VaultCrypto.sha256Hex(blobBytes);
    if (actualSha !== metaResp.ciphertext_sha256) {
      throw new Error("Client SHA-256 mismatch against stored digest!");
    }
    const sigValid = await VaultCrypto.verifyDocumentSignatureClient(
      metaResp.signer_public_sign_key_jwk,
      metaResp.doc_id,
      metaResp.version,
      metaResp.ciphertext_sha256,
      metaResp.metadata_sha256,
      metaResp.signature_b64
    );
    const dek = await VaultCrypto.unwrapDekWithPrivateKey(state.keys.encPrivKey, metaResp.wrapped_dek_b64);
    const meta = await VaultCrypto.decryptMetadata(dek, docId, metaResp.version, metaResp.encrypted_metadata);
    const plainBytes = await VaultCrypto.decryptBlobBytes(dek, docId, metaResp.version, blobBytes);

    state.activeDoc = { ...metaResp, meta, dek };
    state.activeDocPlainBytes = plainBytes;

    $("viewer-title").textContent = meta.title;
    $("viewer-meta").innerHTML = `
      <div><strong>Document ID:</strong> <code>${docId}</code></div>
      <div><strong>Filename:</strong> ${escapeHtml(meta.filename)}</div>
      <div><strong>Permission:</strong> ${escapeHtml(metaResp.permission.toUpperCase())}</div>
      <div><strong>Version:</strong> v${metaResp.version}</div>
      <div><strong>Notes:</strong> ${escapeHtml(meta.notes || "—")}</div>
    `;
    const proofEl = $("viewer-crypto-proof");
    proofEl.className = `status-box ${sigValid ? "status-ok" : "status-err"}`;
    proofEl.innerHTML = `
      <strong>Cryptographic Proof:</strong>
      AES-256-GCM Tag: <strong>VERIFIED</strong> &middot;
      ECDSA P-256 Signature: <strong>${sigValid ? "VALID" : "INVALID"}</strong><br />
      <span class="small-break">SHA-256: <code>${metaResp.ciphertext_sha256}</code></span>
    `;

    const textStr = VaultCrypto.decoder.decode(plainBytes);
    $("viewer-text-preview").textContent = textStr;

    if (metaResp.permission === "owner" || metaResp.permission === "editor") {
      $("viewer-edit-section").classList.remove("hidden");
      $("edit-doc-text").value = textStr;
    } else {
      $("viewer-edit-section").classList.add("hidden");
    }

    showModal("modal-viewer");
  } catch (err) {
    toast(`Cannot open document: ${err.message}`, "error");
  }
}

async function deleteDocument(docId) {
  try {
    await apiFetch(`/api/documents/${docId}`, { method: "DELETE" });
    toast("Document deleted and encrypted blob wiped.");
    await refreshDocuments();
  } catch (err) {
    toast(err.message, "error");
  }
}

/* ==================== SHARING & REVOCATION ==================== */

async function openShareModal(docId) {
  const doc = state.documents.find((d) => d.doc_id === docId);
  if (!doc) return;
  state.activeShareDoc = doc;
  $("share-modal-title").textContent = `Sharing & Revocation — ${doc.meta.title}`;
  $("generated-link-box").classList.add("hidden");

  const select = $("share-recipient");
  select.innerHTML = state.directory
    .filter((u) => u.role !== "admin")
    .map((u) => `<option value="${escapeHtml(u.username)}">@${escapeHtml(u.username)} (${escapeHtml(u.full_name)})</option>`)
    .join("");

  await refreshShareGrants(docId);
  showModal("modal-share");
}

async function refreshShareGrants(docId) {
  const res = await apiFetch(`/api/documents/${docId}/shares`);
  const grantsEl = $("share-grants-list");
  grantsEl.innerHTML = "";
  for (const g of res.grants) {
    const active = !g.revoked_at;
    const row = document.createElement("div");
    row.className = "doc-item";
    row.innerHTML = `
      <div>
        <strong>@${escapeHtml(g.username)}</strong>
        <span class="pill ${active ? "pill-green" : "pill-red"}">${active ? g.permission : "REVOKED"}</span>
        <div class="doc-sub">Granted: ${escapeHtml(g.granted_at)} ${g.expires_at ? " | Expires: " + escapeHtml(g.expires_at) : ""}</div>
      </div>
      ${
        active && g.permission !== "owner"
          ? `<button class="btn btn-danger btn-sm btn-revoke-user" data-uid="${g.user_id}">Revoke &amp; Rotate DEK</button>`
          : ""
      }
    `;
    grantsEl.appendChild(row);
  }

  grantsEl.querySelectorAll(".btn-revoke-user").forEach((btn) =>
    btn.addEventListener("click", () => revokeUserWithDekRotation(docId, btn.dataset.uid))
  );

  const linksEl = $("share-links-list");
  linksEl.innerHTML = res.share_links.length ? "" : `<p class="muted">No share links created yet.</p>`;
  for (const l of res.share_links) {
    const active = !l.revoked_at;
    const row = document.createElement("div");
    row.className = "doc-item";
    row.innerHTML = `
      <div>
        <code>${l.id.slice(0, 12)}...</code>
        <span class="pill ${active ? "pill-blue" : "pill-red"}">${active ? "ACTIVE" : "REVOKED"}</span>
        <div class="doc-sub">Downloads: ${l.download_count}/${l.max_downloads} &middot; Expires: ${escapeHtml(l.expires_at)}</div>
      </div>
      ${active ? `<button class="btn btn-danger btn-sm btn-revoke-link" data-lid="${l.id}">Revoke Link</button>` : ""}
    `;
    linksEl.appendChild(row);
  }
  linksEl.querySelectorAll(".btn-revoke-link").forEach((btn) =>
    btn.addEventListener("click", async () => {
      await apiFetch(`/api/share-links/${btn.dataset.lid}`, { method: "DELETE" });
      toast("Share link revoked.");
      await refreshShareGrants(docId);
    })
  );
}

async function revokeUserWithDekRotation(docId, targetUserId) {
  try {
    const doc = state.documents.find((d) => d.doc_id === docId);
    const metaResp = await apiFetch(`/api/documents/${docId}`);
    const blobBytes = await apiFetch(`/api/documents/${docId}/blob`);
    const currentDek = await VaultCrypto.unwrapDekWithPrivateKey(state.keys.encPrivKey, metaResp.wrapped_dek_b64);
    const meta = await VaultCrypto.decryptMetadata(currentDek, docId, metaResp.version, metaResp.encrypted_metadata);
    const plainBytes = await VaultCrypto.decryptBlobBytes(currentDek, docId, metaResp.version, blobBytes);

    // Generate brand-new DEK for version + 1 (cryptographic revocation)
    const newVersion = metaResp.version + 1;
    const { dekBytes: freshDek, payload } = await VaultCrypto.encryptDocumentPayload({
      docId,
      version: newVersion,
      title: meta.title,
      filename: meta.filename,
      mimeType: meta.mime_type,
      notes: meta.notes || "",
      plaintextBytes: plainBytes,
      ownerPubEncJwk: state.user.public_enc_key_jwk,
      signerPrivKey: state.keys.signPrivKey,
      existingDekBytes: null,
    });

    const shares = await apiFetch(`/api/documents/${docId}/shares`);
    const rotatedWrapped = [];
    for (const g of shares.grants) {
      if (!g.revoked_at && g.user_id !== targetUserId) {
        rotatedWrapped.push({
          user_id: g.user_id,
          wrapped_dek_b64: await VaultCrypto.wrapDekForPublicKey(g.public_enc_key_jwk, freshDek),
        });
      }
    }

    await apiFetch(`/api/documents/${docId}/revoke`, {
      method: "POST",
      json: {
        user_id: targetUserId,
        rotated_version: newVersion,
        rotated_encrypted_metadata: payload.encrypted_metadata,
        rotated_ciphertext_b64: payload.ciphertext_b64,
        rotated_ciphertext_sha256: payload.ciphertext_sha256,
        rotated_metadata_sha256: payload.metadata_sha256,
        rotated_signature_b64: payload.signature_b64,
        rotated_wrapped_deks: rotatedWrapped,
      },
    });
    toast(`Access revoked and DEK rotated to v${newVersion}.`);
    await refreshShareGrants(docId);
    await refreshDocuments();
  } catch (err) {
    toast(`Revocation failed: ${err.message}`, "error");
  }
}

/* ==================== ADMIN CONSOLE ==================== */

async function refreshAdminConsole() {
  const [usersRes, logsRes, anomRes] = await Promise.all([
    apiFetch("/api/admin/users"),
    apiFetch(`/api/admin/audit-logs?limit=100&status_filter=${encodeURIComponent($("audit-filter").value)}`),
    apiFetch("/api/admin/anomalies"),
  ]);

  const utb = $("admin-users-tbody");
  utb.innerHTML = usersRes.users
    .map(
      (u) => `
      <tr>
        <td><strong>@${escapeHtml(u.username)}</strong><br/><span class="muted">${escapeHtml(u.email)}</span></td>
        <td><span class="pill ${u.role === "admin" ? "pill-amber" : "pill-blue"}">${escapeHtml(u.role)}</span></td>
        <td>${u.totp_enabled ? "Enabled" : "Off"}</td>
        <td>${u.is_active ? (u.locked_until ? "Locked" : "Active") : "Suspended"}</td>
        <td class="btn-row">
          ${u.username !== state.user.username ? `<button class="btn btn-secondary btn-sm btn-toggle-user" data-uid="${u.id}" data-active="${u.is_active ? 1 : 0}">${u.is_active ? "Suspend" : "Activate"}</button>` : ""}
          ${u.locked_until ? `<button class="btn btn-primary btn-sm btn-unlock-user" data-uid="${u.id}">Unlock</button>` : ""}
        </td>
      </tr>`
    )
    .join("");

  utb.querySelectorAll(".btn-toggle-user").forEach((btn) =>
    btn.addEventListener("click", async () => {
      const currentlyActive = btn.dataset.active === "1";
      await apiFetch(`/api/admin/users/${btn.dataset.uid}`, {
        method: "PATCH",
        json: { is_active: !currentlyActive },
      });
      toast(`User ${currentlyActive ? "suspended" : "activated"}.`);
      await refreshAdminConsole();
    })
  );
  utb.querySelectorAll(".btn-unlock-user").forEach((btn) =>
    btn.addEventListener("click", async () => {
      await apiFetch(`/api/admin/users/${btn.dataset.uid}`, {
        method: "PATCH",
        json: { unlock_account: true },
      });
      toast("Account unlocked.");
      await refreshAdminConsole();
    })
  );

  const anomEl = $("anomaly-list");
  anomEl.innerHTML = anomRes.alerts.length
    ? anomRes.alerts
        .map(
          (a) => `
        <div class="status-box status-err">
          <span class="pill pill-red">${escapeHtml(a.severity)}</span>
          <strong>${escapeHtml(a.type)}</strong> — @${escapeHtml(a.actor)}<br/>
          ${escapeHtml(a.summary)}
        </div>`
        )
        .join("")
    : `<div class="status-box status-ok">No suspicious patterns detected in current window.</div>`;

  $("audit-logs-tbody").innerHTML = logsRes.logs
    .map((l) => {
      const stClass = l.status === "SUCCESS" ? "pill-green" : l.status === "DENIED" ? "pill-amber" : "pill-red";
      return `
      <tr>
        <td>${l.seq}</td>
        <td>${escapeHtml(l.timestamp)}</td>
        <td>@${escapeHtml(l.actor_username || "anon")}</td>
        <td><code>${escapeHtml(l.action)}</code></td>
        <td>${escapeHtml(l.resource_type)}<br/><code class="small-break">${escapeHtml((l.resource_id || "").slice(0, 14))}</code></td>
        <td><span class="pill ${stClass}">${escapeHtml(l.status)}</span></td>
        <td class="small-break"><code>${escapeHtml(l.details_json)}</code></td>
        <td><code>${escapeHtml(l.entry_hash.slice(0, 10))}...</code></td>
      </tr>`;
    })
    .join("");
}

/* ==================== EVENT BINDINGS ==================== */

window.addEventListener("DOMContentLoaded", () => {
  const shareToken = document.body.dataset.shareToken;
  if (shareToken) {
    handleShareLinkPage(shareToken);
    return;
  }

  $("tab-login").onclick = () => {
    $("tab-login").classList.add("active");
    $("tab-register").classList.remove("active");
    $("login-form").classList.remove("hidden");
    $("mfa-form").classList.add("hidden");
    $("register-form").classList.add("hidden");
  };
  $("tab-register").onclick = () => {
    $("tab-register").classList.add("active");
    $("tab-login").classList.remove("active");
    $("register-form").classList.remove("hidden");
    $("login-form").classList.add("hidden");
    $("mfa-form").classList.add("hidden");
  };

  document.querySelectorAll(".demo-fill").forEach((btn) =>
    btn.addEventListener("click", () => {
      $("login-username").value = btn.dataset.user;
      $("login-password").value = btn.dataset.pass;
    })
  );

  $("login-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await handleLogin($("login-username").value.trim(), $("login-password").value);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("mfa-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/auth/mfa/verify", {
        method: "POST",
        json: {
          challenge_token: state.pendingMfaChallenge,
          code: $("mfa-code").value.trim(),
        },
      });
      await enterDashboard(res);
      toast("MFA verified and vault unlocked.");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-mfa-cancel").onclick = () => {
    $("mfa-form").classList.add("hidden");
    $("login-form").classList.remove("hidden");
  };

  $("register-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const username = $("reg-username").value.trim();
      const email = $("reg-email").value.trim();
      const fullName = $("reg-fullname").value.trim();
      const password = $("reg-password").value;
      const mat = await VaultCrypto.generateRegistrationMaterial(username, password);
      await apiFetch("/api/auth/register", {
        method: "POST",
        json: { username, email, full_name: fullName, ...mat },
      });
      toast("Account registered with local E2EE keypairs! Signing in...");
      await handleLogin(username, password);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-logout").onclick = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch (_) {}
    state.csrfToken = null;
    state.user = null;
    state.keys = null;
    state.pendingKek = null;
    $("dashboard-view").classList.add("hidden");
    $("topbar-user").classList.add("hidden");
    $("auth-view").classList.remove("hidden");
    toast("Session closed and client keys wiped from memory.");
  };

  $("upload-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const title = $("doc-title").value.trim();
      const notes = $("doc-notes").value.trim();
      const fileInput = $("doc-file").files[0];
      let plaintextBytes, filename, mimeType;
      if (fileInput) {
        plaintextBytes = new Uint8Array(await fileInput.arrayBuffer());
        filename = fileInput.name;
        mimeType = fileInput.type || "application/octet-stream";
      } else {
        const text = $("doc-text").value;
        if (!text.trim()) throw new Error("Provide a file or text content.");
        plaintextBytes = VaultCrypto.encoder.encode(text);
        filename = `${title.toLowerCase().replace(/[^a-z0-9]+/g, "_") || "document"}.txt`;
        mimeType = "text/plain";
      }

      const { payload } = await VaultCrypto.encryptDocumentPayload({
        version: 1,
        title,
        filename,
        mimeType,
        notes,
        plaintextBytes,
        ownerPubEncJwk: state.user.public_enc_key_jwk,
        signerPrivKey: state.keys.signPrivKey,
      });

      await apiFetch("/api/documents", { method: "POST", json: payload });
      $("upload-form").reset();
      toast("Document encrypted, signed, and uploaded!");
      await refreshDocuments();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-refresh-docs").onclick = () => refreshDocuments().catch((e) => toast(e.message, "error"));

  $("btn-viewer-download").onclick = () => {
    if (!state.activeDoc || !state.activeDocPlainBytes) return;
    triggerDownload(
      state.activeDocPlainBytes,
      state.activeDoc.meta.filename,
      state.activeDoc.meta.mime_type
    );
  };

  $("btn-viewer-verify").onclick = async () => {
    if (!state.activeDoc) return;
    try {
      const rep = await apiFetch(`/api/documents/${state.activeDoc.doc_id}/verify`, { method: "POST" });
      toast(
        `Server Integrity Check: hash_match=${rep.ciphertext_hash_match}, signature_valid=${rep.signature_valid}`
      );
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-save-edit").onclick = async () => {
    if (!state.activeDoc) return;
    try {
      const newBytes = VaultCrypto.encoder.encode($("edit-doc-text").value);
      const nextVersion = state.activeDoc.version + 1;
      const { payload } = await VaultCrypto.encryptDocumentPayload({
        docId: state.activeDoc.doc_id,
        version: nextVersion,
        title: state.activeDoc.meta.title,
        filename: state.activeDoc.meta.filename,
        mimeType: state.activeDoc.meta.mime_type,
        notes: state.activeDoc.meta.notes || "",
        plaintextBytes: newBytes,
        ownerPubEncJwk: state.user.public_enc_key_jwk,
        signerPrivKey: state.keys.signPrivKey,
        existingDekBytes: state.activeDoc.dek,
      });
      await apiFetch(`/api/documents/${state.activeDoc.doc_id}`, {
        method: "PUT",
        json: {
          expected_version: state.activeDoc.version,
          encrypted_metadata: payload.encrypted_metadata,
          ciphertext_b64: payload.ciphertext_b64,
          ciphertext_sha256: payload.ciphertext_sha256,
          metadata_sha256: payload.metadata_sha256,
          signature_b64: payload.signature_b64,
        },
      });
      hideModal("modal-viewer");
      toast(`Document updated to v${nextVersion} with new ECDSA signature.`);
      await refreshDocuments();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("share-user-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const doc = state.activeShareDoc;
      const recipientUsername = $("share-recipient").value;
      const recipient = state.directory.find((u) => u.username === recipientUsername);
      if (!recipient) throw new Error("Select a valid recipient.");
      const hours = $("share-expiry-hours").value.trim();
      const expiresAt = hours
        ? new Date(Date.now() + Number(hours) * 3600 * 1000).toISOString()
        : null;
      const wrappedDek = await VaultCrypto.wrapDekForPublicKey(recipient.public_enc_key_jwk, doc.dek);
      await apiFetch(`/api/documents/${doc.doc_id}/share`, {
        method: "POST",
        json: {
          recipient_username: recipientUsername,
          permission: $("share-permission").value,
          wrapped_dek_b64: wrappedDek,
          expires_at: expiresAt,
        },
      });
      toast(`Shared with @${recipientUsername}`);
      await refreshShareGrants(doc.doc_id);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("share-link-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const doc = state.activeShareDoc;
      const linkToken = VaultCrypto.bytesToBase64Url(VaultCrypto.randomBytes(24));
      const { linkKeyB64Url, wrappedDekByLink } = await VaultCrypto.wrapDekForShareLink(doc.dek);
      const hours = Number($("link-expiry-hours").value);
      const maxDownloads = Number($("link-max-downloads").value);
      const expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();

      await apiFetch(`/api/documents/${doc.doc_id}/share-links`, {
        method: "POST",
        json: {
          link_token: linkToken,
          wrapped_dek_by_link: wrappedDekByLink,
          expires_at: expiresAt,
          max_downloads: maxDownloads,
        },
      });

      const fullUrl = `${window.location.origin}/share/${linkToken}#key=${linkKeyB64Url}`;
      const box = $("generated-link-box");
      box.classList.remove("hidden");
      box.innerHTML = `<strong>Share Link Created (copy now):</strong><br/><code class="small-break">${escapeHtml(fullUrl)}</code>`;
      await refreshShareGrants(doc.doc_id);
      toast("Expiring share link generated.");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-security-settings").onclick = () => {
    $("mfa-status-text").textContent = state.user.totp_enabled
      ? "TOTP 2FA is currently ENABLED on this account."
      : "TOTP 2FA is currently OFF. Enable 2FA to protect account login.";
    $("mfa-setup-box").classList.add("hidden");
    showModal("modal-security");
  };

  $("btn-setup-mfa").onclick = async () => {
    try {
      const res = await apiFetch("/api/auth/mfa/setup", { method: "POST" });
      $("mfa-secret-val").textContent = res.secret;
      $("mfa-uri-val").textContent = res.provisioning_uri;
      $("mfa-recovery-val").textContent = res.recovery_codes.join("\n");
      $("mfa-setup-box").classList.remove("hidden");
      toast("TOTP secret & recovery codes generated. Confirm with a 6-digit code to activate.");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-confirm-mfa").onclick = async () => {
    try {
      await apiFetch("/api/auth/mfa/confirm", {
        method: "POST",
        json: { code: $("mfa-confirm-code").value.trim() },
      });
      state.user.totp_enabled = true;
      $("mfa-status-text").textContent = "TOTP 2FA is currently ENABLED on this account.";
      toast("2FA activated!");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("change-pw-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const cur = await VaultCrypto.deriveClientSecrets($("cp-current").value, state.user.kdf_salt_b64);
      const newSalt = VaultCrypto.bytesToBase64(VaultCrypto.randomBytes(16));
      const next = await VaultCrypto.deriveClientSecrets($("cp-new").value, newSalt);
      const rewrapped = await VaultCrypto.encryptPrivateBundle(
        state.user.username,
        next.kek,
        state.keys.encPrivDer,
        state.keys.signPrivDer
      );
      await apiFetch("/api/auth/change-password", {
        method: "POST",
        json: {
          current_auth_secret: cur.authSecret,
          new_auth_secret: next.authSecret,
          new_kdf_salt_b64: newSalt,
          new_encrypted_private_bundle: rewrapped,
        },
      });
      state.user.kdf_salt_b64 = newSalt;
      state.pendingKek = next.kek;
      $("change-pw-form").reset();
      toast("Password rotated and private key bundle re-wrapped.");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-verify-audit").onclick = async () => {
    try {
      const res = await apiFetch("/api/admin/audit-verify");
      const banner = $("audit-verify-banner");
      if (res.valid) {
        banner.className = "status-box status-ok";
        banner.innerHTML = `<strong>AUDIT CHAIN VERIFIED:</strong> ${res.total_entries} entries intact (last seq=${res.last_seq}, hash=<code>${res.last_entry_hash.slice(0, 16)}...</code>)`;
      } else {
        banner.className = "status-box status-err";
        banner.innerHTML = `<strong>AUDIT TAMPERING DETECTED:</strong> ${res.issues.map((i) => `${i.issue}: ${escapeHtml(i.detail)}`).join(" | ")}`;
        await refreshAdminConsole();
      }
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-refresh-admin").onclick = () => refreshAdminConsole().catch((e) => toast(e.message, "error"));
  $("audit-filter").onchange = () => refreshAdminConsole().catch((e) => toast(e.message, "error"));

  document.querySelectorAll("[data-close]").forEach((btn) =>
    btn.addEventListener("click", () => hideModal(btn.dataset.close))
  );
});
