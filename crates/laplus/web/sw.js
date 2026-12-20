// laplus service worker: caches the static app shell so tapping a push
// notification while Tailscale is off still opens the app immediately and
// retries once connected; shows pushed requests while closed and opens the app
// when tapped. Holds no secret: pushes carry only the request's summary.
const CACHE = "laplus-shell-v2";
const SHELL = ["/", "/app.js", "/icon.png", "/manifest.webmanifest"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {}).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith("/api/")) return;
  const key = req.mode === "navigate" || url.pathname === "/" ? "/" : url.pathname;
  if (!SHELL.includes(key)) return;
  // Serve the cached shell at once (offline/Tailscale-off safe) and refresh in the background.
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const cached = await cache.match(key);
    const fresh = fetch(key).then((r) => {
      if (r && r.ok) cache.put(key, r.clone());
      return r;
    }).catch(() => null);
    if (cached) {
      event.waitUntil(fresh);
      return cached;
    }
    return (await fresh) || new Response("Offline", { status: 503 });
  })());
});

self.addEventListener("push", (event) => {
  let m = {};
  try { m = event.data ? event.data.json() : {}; } catch (e) { m = { body: event.data ? event.data.text() : "" }; }
  event.waitUntil(self.registration.showNotification(m.title || "laplus", {
    body: m.body || "",
    tag: m.tag || undefined,
    icon: "/icon.png",
    data: { url: m.url || "/" },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = new URL((event.notification.data && event.notification.data.url) || "/", self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const w of windows) {
      await w.focus();
      w.postMessage({ type: "refresh" });
      return;
    }
    await self.clients.openWindow(url);
  })());
});
