// Airlock service worker: push notifications ONLY.
// - No `fetch` handler and no cache — the app always goes straight to the bridge (no-store),
//   so the SW cannot serve a stale or tampered UI.
// - The push payload is only the request number ({"id":42}); details (alias, command) are visible
//   only inside the app after signing in with a passkey. Nothing can be approved from the notification.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  let data = {};
  try {
    data = e.data ? e.data.json() : {};
  } catch (_) {
    data = {};
  }
  let body = "A new request is waiting for your decision";
  let tag = "airlock";
  if (data && data.test === true) {
    body = "Notifications are working";
    tag = "airlock-test";
  } else if (data && Number.isSafeInteger(data.id) && data.id >= 0) {
    body = "New request #" + data.id;
    tag = "req-" + data.id;
  }
  // userVisibleOnly: every push MUST show a notification (otherwise Safari revokes the subscription).
  e.waitUntil(
    self.registration.showNotification("Airlock", {
      body,
      tag,
      icon: "icon-192.png",
      badge: "icon-192.png",
    }),
  );
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    (async () => {
      const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const c of all) {
        if (new URL(c.url).origin === self.location.origin && "focus" in c) return c.focus();
      }
      return self.clients.openWindow("/");
    })(),
  );
});
