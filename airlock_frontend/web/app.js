// Bootstrap WASM. A separate file (not inline) — CSP without 'unsafe-inline'.
// The load error is inserted via textContent (no innerHTML).
//
// __AIRLOCK_V__ is replaced by the release workflow with the release version: every release has
// different JS/WASM URLs, so the browser will not combine new JS with cached old WASM (LinkError
// "import function … must be callable" after updating from a version without no-store headers).
const V = "__AIRLOCK_V__";
document.getElementById("host").textContent = location.hostname;

// The on-screen keyboard on iOS does not shrink the layout — only visualViewport does. We expose its
// height as --kb so the sheet (position: fixed, at the bottom edge) sits above the keyboard.
const vv = window.visualViewport;
if (vv) {
  const root = document.documentElement;
  const sync = () => {
    const kb = Math.max(0, Math.round(window.innerHeight - vv.height - vv.offsetTop));
    root.style.setProperty("--kb", kb + "px");
    root.classList.toggle("kb-open", kb > 80);
  };
  vv.addEventListener("resize", sync);
  vv.addEventListener("scroll", sync);
  sync();
}
// --- Web Push ---------------------------------------------------------------------------
// The bridge sends ONLY the request number through the browser's push service (Apple/Google/Mozilla),
// encrypted with this device's key. Details and approval — only inside the app.
// iOS: works only in an app added to the Home Screen (iOS 16.4+), and consent must be
// requested directly inside the click — that is why the button handling is here and not in WASM.
const q = (path, session) => `${path}?session=${encodeURIComponent(session)}`;
const b64uToBytes = (s) => {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};
const isIOS = /iP(hone|ad|od)/.test(navigator.userAgent) ||
  (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
const pushCapable = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

async function swReg() {
  return navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "none" });
}

async function postSub(sub, session) {
  const r = await fetch(q("/push/subscribe", session), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(sub.toJSON()),
    cache: "no-store",
  });
  if (!r.ok) throw new Error("bridge rejected the subscription (" + r.status + ")");
}

async function pushState() {
  if (!pushCapable) {
    if (isIOS && !standalone) return "needs-install";
    return "Notification" in window ? "local" : "unsupported";
  }
  if (Notification.permission === "denied") return "denied";
  const reg = await navigator.serviceWorker.getRegistration("/");
  const sub = reg && (await reg.pushManager.getSubscription());
  return sub ? "on" : "off";
}

async function pushEnable(session, perm) {
  if ((await perm) !== "granted") throw new Error("notification permission not granted");
  const reg = await swReg();
  await navigator.serviceWorker.ready;
  const kr = await fetch(q("/push/key", session), { cache: "no-store" });
  if (!kr.ok) throw new Error("bridge: push unavailable (" + kr.status + ")");
  const { key } = await kr.json();
  let sub = await reg.pushManager.getSubscription();
  // A different VAPID key (e.g. a fresh bridge install) = the old subscription is useless.
  if (sub && sub.options && sub.options.applicationServerKey) {
    const cur = new Uint8Array(sub.options.applicationServerKey);
    const want = b64uToBytes(key);
    if (cur.length !== want.length || cur.some((v, i) => v !== want[i])) {
      await sub.unsubscribe();
      sub = null;
    }
  }
  if (!sub) {
    sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64uToBytes(key) });
  }
  await postSub(sub, session);
  const tr = await fetch(q("/push/test", session), { method: "POST", cache: "no-store" });
  const t = tr.ok ? await tr.json() : { delivered: 0 };
  if (!t.delivered) throw new Error("push server did not accept the notification (see the bridge log for details)");
}

// Called from WASM after login: sets up the #notif-on button and refreshes the subscription on the bridge.
window.airlockPush = {
  async attach(session) {
    const btn = document.getElementById("notif-on");
    const label = (t) => { if (btn) btn.lastChild.textContent = " " + t; };
    let st;
    try {
      st = await pushState();
    } catch (_) {
      st = "unsupported";
    }
    window.airlockPushOn = st === "on";
    if (st === "on") {
      // Refresh on the bridge (e.g. the list may have been lost after a reinstall).
      try {
        const reg = await navigator.serviceWorker.getRegistration("/");
        const sub = reg && (await reg.pushManager.getSubscription());
        if (sub) await postSub(sub, session);
      } catch (e) {
        console.warn("push sync:", e);
      }
      return;
    }
    if (!btn) return;
    if (st === "unsupported" || st === "denied") return;
    if (st === "local" && Notification.permission !== "default") return;
    if (st === "needs-install") label("notifications: add to Home Screen");
    btn.hidden = false;
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (st === "needs-install") {
        label("Share → Add to Home Screen");
        return;
      }
      // Permission MUST be requested synchronously inside the gesture (iOS).
      const perm = Notification.requestPermission();
      if (st === "local") {
        btn.hidden = true;
        return;
      }
      label("enabling…");
      pushEnable(session, perm).then(
        () => {
          window.airlockPushOn = true;
          btn.hidden = true;
        },
        (e) => {
          console.warn("push:", e);
          label("notifications: error");
          btn.title = String(e && e.message ? e.message : e);
        },
      );
    });
  },
};

import(`./airlock_frontend.js?v=${V}`)
  .then((m) =>
    m.default({
      module_or_path: new URL(`airlock_frontend_bg.wasm?v=${V}`, import.meta.url),
    }),
  )
  .catch((e) => {
    const app = document.getElementById("app");
    app.textContent = "";
    const box = document.createElement("div");
    box.className = "center pad";
    const h = document.createElement("h2");
    h.className = "t-danger";
    h.textContent = "Load error";
    const p = document.createElement("p");
    p.className = "lead";
    p.textContent = String(e);
    box.append(h, p);
    if (e instanceof WebAssembly.LinkError) {
      const hint = document.createElement("p");
      hint.className = "lead";
      hint.textContent =
        "The browser is holding an old version of the app. Clear the site data for " +
        location.hostname + " (iPhone: Settings → Safari → Advanced → Website Data) and reopen the page.";
      box.append(hint);
    }
    app.append(box);
  });
