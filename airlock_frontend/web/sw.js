// Airlock service worker: push notifications ONLY.
// - No `fetch` handler and no cache — the app always goes straight to the bridge (no-store),
//   so the SW cannot serve a stale or tampered UI.
// - The push payload is only the request number ({"id":42}); details (alias, command) are visible
//   only inside the app after signing in with a passkey. Nothing can be approved from the notification.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

// Notification texts per language, picked from the device's preferred languages.
// Wording follows Apple's guidance: a short title that says what happened, a body
// that says what to do next. To add a language, add one entry here.
const STRINGS = {
  en: {
    title: "Access request",
    body: "An agent is waiting for your approval. Open Airlock to review the command.",
    testTitle: "Notifications are on",
    testBody: "Airlock will let you know when an agent asks for a secret.",
    passkeyTitle: "New passkey added",
    passkeyBody: "A passkey was just added to Airlock. If this wasn't you, remove it and check your vault.",
  },
  pl: {
    title: "Prośba o dostęp",
    body: "Agent czeka na Twoje zatwierdzenie. Otwórz Airlock, żeby sprawdzić polecenie.",
    testTitle: "Powiadomienia włączone",
    testBody: "Airlock da znać, gdy agent poprosi o sekret.",
    passkeyTitle: "Dodano nowy passkey",
    passkeyBody: "Do Airlocka właśnie dodano passkey. Jeśli to nie Ty, usuń go i sprawdź sejf.",
  },
};

function strings() {
  const langs = self.navigator.languages && self.navigator.languages.length
    ? self.navigator.languages
    : [self.navigator.language || "en"];
  for (const l of langs) {
    const base = String(l).toLowerCase().split("-")[0];
    if (STRINGS[base]) return STRINGS[base];
  }
  return STRINGS.en;
}

self.addEventListener("push", (e) => {
  let data = {};
  try {
    data = e.data ? e.data.json() : {};
  } catch (_) {
    data = {};
  }
  // Still no alias or command: the lock screen is not a trusted place,
  // and the payload never carries them anyway.
  const t = strings();
  let title = t.title;
  let body = t.body;
  let tag = "airlock";
  if (data && data.test === true) {
    title = t.testTitle;
    body = t.testBody;
    tag = "airlock-test";
  } else if (data && data.notice === "passkey_registered") {
    title = t.passkeyTitle;
    body = t.passkeyBody;
    tag = "airlock-passkey-" + Date.now();
  } else if (data && Number.isSafeInteger(data.id) && data.id >= 0) {
    title = t.title + " #" + data.id;
    tag = "req-" + data.id;
  }
  // userVisibleOnly: every push MUST show a notification (otherwise Safari revokes the subscription).
  e.waitUntil(
    (async () => {
      await self.registration.showNotification(title, {
        body,
        tag,
        renotify: true,
        timestamp: Date.now(),
        icon: "icon-192.png",
        badge: "icon-192.png",
        data: { id: Number.isSafeInteger(data.id) ? data.id : null },
      });
      await syncBadge();
    })(),
  );
});

// App icon badge (Home Screen web app on iOS/iPadOS, installed PWA elsewhere):
// the number of request notifications still waiting in Notification Center.
async function syncBadge() {
  if (!("setAppBadge" in self.navigator)) return;
  try {
    const open = (await self.registration.getNotifications()).filter((n) => n.tag.startsWith("req-"));
    if (open.length) await self.navigator.setAppBadge(open.length);
    else await self.navigator.clearAppBadge();
  } catch (_) {
    /* badging is best-effort */
  }
}

self.addEventListener("notificationclose", (e) => e.waitUntil(syncBadge()));

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    (async () => {
      await syncBadge();
      const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const c of all) {
        if (new URL(c.url).origin === self.location.origin && "focus" in c) return c.focus();
      }
      return self.clients.openWindow("/");
    })(),
  );
});
