// laplus service worker: caches the static app shell so tapping a push
// notification while Tailscale is off still opens the app immediately and
// retries once connected; shows pushed requests while closed and opens the app
// when tapped. Holds no secret: pushes carry only the request's summary.
const CACHE = "laplus-shell-__VER__";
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
  // Network-first with a short timeout: online opens pick up new shells on the
  // first load; offline/Tailscale-off opens fall back to the cached shell fast.
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 1200);
    try {
      const r = await fetch(key, { cache: "no-cache", signal: ctrl.signal });
      if (r && r.ok) {
        cache.put(key, r.clone());
        return r;
      }
    } catch (e) {} finally {
      clearTimeout(timer);
    }
    return (await cache.match(key)) || new Response("Offline", { status: 503 });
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
