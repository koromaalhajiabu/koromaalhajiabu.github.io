"use strict";
const CACHE_NAME = "koroma-leone-tech-site-v48";
// Keep first installation small; other same-origin pages and assets are cached on first visit.
const CORE_ASSETS = [
  "/", "/index.html", "/customer-centre.html", "/customer-centre.js?v=1", "/products.html", "/sme-business-os.html", "/digital-academy.html", "/education.html", "/wassce-digital-classroom.html", "/slfa-league-app.html", "/site.webmanifest", "/install-centre.html", "/install-help.html", "/site-update.js?v=5", "/release.json", "/security-desk.html", "/security-cases.html", "/security-track.html", "/security-repair.html",
  "/pwa-icon.svg", "/pwa-icon-192.png", "/pwa-icon-512.png", "/icon.svg",
  "/koroma-leone-tech-crest.svg",
  "/homepage-full-style-performance-v2.css?v=2",
  "/homepage-conversion-v1.css?v=1",
  "/homepage-revenue-v1.css?v=2",
  "/supporting-pages-visual-system-v1.css?v=1",
  "/site-responsive-audit-v1.css?v=1",
  "/offline.html"
];
self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    await Promise.allSettled(CORE_ASSETS.map(async path => {
      const response = await fetch(path, { cache: "reload" });
      if (response.ok) await cache.put(path, response);
    }));
    // The update coordinator waits for customer approval before activating a waiting worker.
  })());
});
self.addEventListener("message", event => {
  if (event.data && event.data.type === "KLT_SKIP_WAITING") self.skipWaiting();
});
self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    const previousCaches = keys.filter(key =>
      key.startsWith("koroma-leone-tech-site-") && key !== CACHE_NAME
    );
    const currentCache = await caches.open(CACHE_NAME);

    // Carry forward previously visited pages/assets, while keeping fresh precache entries.
    for (const key of previousCaches) {
      const previousCache = await caches.open(key);
      for (const request of await previousCache.keys()) {
        if (await currentCache.match(request)) continue;
        const response = await previousCache.match(request);
        if (response) await currentCache.put(request, response);
      }
      await caches.delete(key);
    }
    await self.clients.claim();
  })());
});
self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (request.mode === "navigate") {
    event.respondWith((async () => {
      try {
        const response = await fetch(request);
        if (response.ok) {
          const cache = await caches.open(CACHE_NAME);
          await cache.put(request, response.clone());
        }
        return response;
      } catch {
        return (await caches.match(request, { ignoreSearch: true })) ||
          (await caches.match("/offline.html")) ||
          (await caches.match("/index.html")) || Response.error();
      }
    })());
    return;
  }
  event.respondWith((async () => {
    const cached = await caches.match(request);
    if (cached) return cached;
    try {
      const response = await fetch(request);
      if (response.ok) {
        const cache = await caches.open(CACHE_NAME);
        await cache.put(request, response.clone());
      }
      return response;
    } catch { return cached || Response.error(); }
  })());
});