"use strict";
const CACHE_NAME = "koroma-leone-tech-site-v1";
const CORE_ASSETS = [
  "./",
  "./index.html",
  "./site.webmanifest",
  "./icon.svg",
  "./koroma-leone-tech-crest.svg",
  "./homepage-premium-2026.css",
  "./homepage-dynamic-motion.css",
  "./main-site-refinement.css",
  "./support.html",
  "./privacy.html",
  "./terms.html",
  "./sme-business-os.html",
  "./education.html",
  "./digital-academy.html",
  "./slfa-league-app.html"
];
self.addEventListener("install", event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(CORE_ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith("koroma-leone-tech-site-") && key !== CACHE_NAME).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) return;
  if (request.mode === "navigate") {
    event.respondWith(fetch(request).then(response => {
      if (response && response.ok) {
        const copy = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put(request, copy));
      }
      return response;
    }).catch(() => caches.match(request).then(cached => cached || caches.match("./index.html"))));
    return;
  }
  event.respondWith(caches.match(request).then(cached => {
    const network = fetch(request).then(response => {
      if (response && response.ok) {
        const copy = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put(request, copy));
      }
      return response;
    }).catch(() => cached);
    return cached || network;
  }));
});