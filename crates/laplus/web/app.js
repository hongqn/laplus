// laplus phone app: pair this phone (a code from `laplus phone pair` and a
// passkey), turn on notifications, and approve or decline requests. Approving
// signs the request's own challenge with the passkey (Face ID); declining
// needs nothing more. Everything shown comes from the Mac as text, never as
// HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const main = $("main");
let state = null;
let busy = false;
let shown = "";
let refreshCtrl = null;
let scannedCode = (() => {
  const m = location.hash.match(/^#code=([A-Za-z0-9-]{4,16})$/);
  if (!m) return "";
  try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
  return m[1].toUpperCase();
})();

function el(tag, props, ...kids) {
  const e = Object.assign(document.createElement(tag), props || {});
  for (const k of kids) if (k) e.append(k);
  return e;
}
const b64 = {
  enc(buf) {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(s) {
    const t = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(t, (c) => c.charCodeAt(0));
  },
};

async function api(path, body, signal) {
  const init = body === undefined
    ? { credentials: "same-origin", signal }
    : {
        method: "POST", credentials: "same-origin", signal,
        headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      };
  const r = await fetch(path, init);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "HTTP " + r.status);
  return data;
}

const standalone = () => window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
const ios = () => /iPhone|iPad|iPod/.test(navigator.userAgent);

async function refresh(force) {
  if (busy) return;
  if (refreshCtrl) {
    if (!force) return;
    refreshCtrl.abort();
  }
  const ctrl = new AbortController();
  refreshCtrl = ctrl;
  const timer = setTimeout(() => ctrl.abort(), 3500);
  try {
    state = await api("/api/state", undefined, ctrl.signal);
    $("status").textContent = "";
  } catch (e) {
    if (refreshCtrl === ctrl) {
      $("status").textContent = "offline";
      if (!state && shown !== "offline") { shown = "offline"; renderOffline(); }
    }
    return;
  } finally {
    clearTimeout(timer);
    if (refreshCtrl === ctrl) refreshCtrl = null;
  }
  // Redraw only on a change, so typing a code or reading a card is not interrupted.
  const now = JSON.stringify([state.paired, !!state.register, (state.requests || []).map((r) => r.id)]);
  if (now !== shown) { shown = now; render(); }
}

function renderOffline() {
  main.replaceChildren();
  const retry = el("button", { className: "primary", textContent: "Retry now" });
  retry.onclick = () => refresh(true);
  main.append(el("div", { className: "card" },
    el("div", { className: "kicker", textContent: "Offline" }),
    el("div", { className: "headline", textContent: "Cannot reach your Mac" }),
    el("p", { className: "mute", textContent: "Turn on Tailscale to load the request. Checking again automatically as soon as you switch back." }),
    el("div", { className: "actions" }, retry)));
}

function render() {
  main.replaceChildren();
  if (!state.paired) return main.append(pairCard());
  if (state.register) return main.append(passkeyCard());
  main.append(...requestCards());
  main.append(notifyCard());
}

// ---- pairing ---------------------------------------------------------------
function pairCard() {
  if (ios() && !standalone()) {
    const copyRow = scannedCode ? (() => {
      const btn = el("button", { className: "primary", textContent: "Copy pairing code (" + scannedCode + ")" });
      btn.onclick = async () => {
        try { await navigator.clipboard.writeText(scannedCode); btn.textContent = "Copied " + scannedCode; }
        catch (e) { btn.textContent = scannedCode; }
      };
      return el("div", { className: "actions" }, btn);
    })() : null;
    return el("div", { className: "card" },
      el("div", { className: "kicker", textContent: "Set up" }),
      el("div", { className: "headline", textContent: "Add laplus to your Home Screen" }),
      copyRow,
      el("ol", {},
        el("li", { textContent: "Tap Share, then “Add to Home Screen”." }),
        el("li", { textContent: "Open laplus from the Home Screen." }),
        el("li", { textContent: scannedCode ? "Paste the copied pairing code." : "Enter the code that `laplus phone pair` shows on your Mac." })),
      el("p", { className: "mute", textContent: "Notifications and Face ID approvals work only in the Home Screen app." }));
  }
  const input = el("input", { autocomplete: "one-time-code", autocapitalize: "characters",
    spellcheck: false, placeholder: "ABCD-EFGH", maxLength: 9, value: scannedCode });
  const err = el("p", { className: "error" });
  const go = el("button", { className: "primary", textContent: "Pair this phone" });
  const paste = navigator.clipboard && navigator.clipboard.readText ? (() => {
    const btn = el("button", { textContent: "Paste" });
    btn.onclick = async () => {
      err.textContent = "";
      try {
        const text = (await navigator.clipboard.readText()).trim().toUpperCase();
        const m = text.match(/([A-Z0-9]{4}-?[A-Z0-9]{4})/);
        if (!m) { err.textContent = "No pairing code on the clipboard."; return; }
        input.value = m[1];
      } catch (e) { err.textContent = "Could not read clipboard."; }
    };
    return btn;
  })() : null;
  go.onclick = async () => {
    go.disabled = true; err.textContent = "";
    try { await api("/api/pair", { code: input.value }); scannedCode = ""; await refresh(true); }
    catch (e) { err.textContent = e.message; go.disabled = false; }
  };
  return el("div", { className: "card" },
    el("div", { className: "kicker", textContent: "Pair" }),
    el("div", { className: "headline", textContent: "Enter the pairing code" }),
    el("p", { className: "mute", textContent: "Scan the QR code from `laplus phone pair` to copy the code, or type it below." }),
    input, err, el("div", { className: "actions" }, paste, go));
}

function passkeyCard() {
  const err = el("p", { className: "error" });
  const go = el("button", { className: "primary", textContent: "Set up Face ID approval" });
  go.onclick = async () => {
    go.disabled = true; err.textContent = ""; busy = true;
    try {
      const r = state.register;
      const cred = await navigator.credentials.create({ publicKey: {
        rp: { id: r.rp_id, name: "laplus" },
        user: { id: b64.dec(r.user_id), name: "laplus", displayName: "laplus approvals" },
        challenge: b64.dec(r.challenge),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required",
                                  residentKey: "required" },
        attestation: "none", timeout: 120000,
      } });
      const res = cred.response;
      if (!res.getPublicKey || res.getPublicKeyAlgorithm() !== -7) throw new Error("this browser cannot make an ES256 passkey");
      await api("/api/passkey", {
        id: b64.enc(cred.rawId), public_key: b64.enc(res.getPublicKey()),
        algorithm: res.getPublicKeyAlgorithm(), client_data: b64.enc(res.clientDataJSON),
      });
    } catch (e) { err.textContent = e.message; go.disabled = false; }
    busy = false;
    await refresh(true);
  };
  return el("div", { className: "card" },
    el("div", { className: "kicker", textContent: "Paired" }),
    el("div", { className: "headline", textContent: "One more step: Face ID" }),
    el("p", { className: "mute", textContent: "Every approval will ask for Face ID, so only you can approve, even with the phone unlocked in someone else's hand." }),
    err, el("div", { className: "actions" }, go));
}

// ---- requests --------------------------------------------------------------
function requestCards() {
  if (!state.requests.length) {
    return [el("div", { className: "empty" },
      el("p", { textContent: "No requests waiting." }),
      el("p", { className: "mute", textContent: "When an agent needs 1Password while you are away, it shows up here." }))];
  }
  return state.requests.map(requestCard);
}

function requestCard(r) {
  const err = el("p", { className: "error" });
  const approve = el("button", { className: "approve", textContent: "Approve" });
  const decline = el("button", { className: "decline", textContent: "Decline" });
  const lock = (on) => { approve.disabled = decline.disabled = on; busy = on; };
  decline.onclick = async () => {
    lock(true); err.textContent = "";
    try { await api("/api/decline", { id: r.id }); } catch (e) { err.textContent = e.message; }
    lock(false); shown = ""; await refresh(true);
  };
  approve.onclick = async () => {
    lock(true); err.textContent = "";
    try {
      // Omit allowCredentials so iOS shows the native passkey picker (including
      // 1Password) instead of falling back to cross-device QR; the server still
      // checks credential_id and signature against the registered passkeys.
      const got = await navigator.credentials.get({ publicKey: {
        challenge: b64.dec(r.challenge), rpId: state.rp_id, userVerification: "required", timeout: 60000,
      } });
      const res = got.response;
      await api("/api/approve", {
        id: r.id, credential_id: b64.enc(got.rawId), authenticator_data: b64.enc(res.authenticatorData),
        client_data: b64.enc(res.clientDataJSON), signature: b64.enc(res.signature),
      });
    } catch (e) { err.textContent = e.message; }
    lock(false); await refresh(true);
  };
  const items = r.items || [];
  return el("div", { className: "card" },
    el("div", { className: "kicker", textContent: "Approval requested" }),
    el("div", { className: "headline", textContent: r.headline || r.brief }),
    items.length ? el("ul", { className: "items" }, ...items.map((t) => el("li", { textContent: t }))) : null,
    r.reason
      ? el("div", {}, el("div", { className: "key", textContent: "Reason" }), el("div", { className: "reason", textContent: r.reason }))
      : el("div", { className: "reason none", textContent: "No reason given" }),
    ...(r.details || []).map((d) => el("div", { className: "detail", textContent: d })),
    err, el("div", { className: "actions" }, decline, approve));
}

// ---- notifications -----------------------------------------------------------
function notifyCard() {
  const note = el("p", { className: "mute" });
  const on = el("button", { textContent: "Turn on notifications" });
  const test = el("button", { textContent: "Send a test" });
  on.onclick = () => subscribe(note, true);
  test.onclick = async () => {
    try { const r = await api("/api/test", {}); note.textContent = r.subscriptions ? "Sent." : "No phone is subscribed yet."; }
    catch (e) { note.textContent = e.message; }
  };
  subscribe(note, false);
  return el("div", { className: "card" },
    el("div", { className: "key", textContent: "Notifications" }), note,
    el("div", { className: "actions" }, on, test));
}

async function subscribe(note, ask) {
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
    note.textContent = ios() ? "Open laplus from the Home Screen to get notifications." : "Not supported in this browser.";
    return;
  }
  if (Notification.permission === "denied") {
    note.textContent = "Blocked: allow them in Settings → Notifications → laplus.";
    return;
  }
  if (!ask && Notification.permission !== "granted") { note.textContent = "Off."; return; }
  try {
    if (ask && (await Notification.requestPermission()) !== "granted") { note.textContent = "Not allowed."; return; }
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    const key = b64.dec(state.push_key);
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    await api("/api/subscribe", { subscription: sub.toJSON() });
    note.textContent = "On: requests reach this phone while you are away from the Mac.";
  } catch (e) {
    note.textContent = "Failed: " + e.message;
  }
}

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
  navigator.serviceWorker.addEventListener("message", () => refresh(true));
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(true); });
window.addEventListener("pageshow", () => refresh(true));
window.addEventListener("online", () => refresh(true));
setInterval(() => { if (!document.hidden) refresh(false); }, 1500);
refresh(true);
