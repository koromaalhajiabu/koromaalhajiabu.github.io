/* Automatic update coordinator for the Koroma Leone Tech public website.
   A new worker activates when its updated assets have been cached. */
(() => {
  "use strict";
  if (!("serviceWorker" in navigator) || !window.isSecureContext) return;

  let registration = null;
  let watcherBound = false;
  let checking = false;
  let reloadStarted = false;
  let controlledAtStartup = !!navigator.serviceWorker.controller;

  function activateWaitingWorker() {
    const worker = registration && registration.waiting;
    if (worker) worker.postMessage({ type: "KLT_SKIP_WAITING" });
  }

  function watchRegistration(reg) {
    if (!reg || watcherBound) return;
    registration = reg;
    watcherBound = true;
    registration.addEventListener("updatefound", () => {
      const installing = registration && registration.installing;
      if (!installing) return;
      installing.addEventListener("statechange", () => {
        if (installing.state === "installed") activateWaitingWorker();
      });
    });
    activateWaitingWorker();
  }

  async function inspect() {
    if (checking || !navigator.onLine || document.visibilityState === "hidden") return;
    checking = true;
    try {
      if (!registration) {
        registration = await navigator.serviceWorker.getRegistration(location.href);
        if (!registration) return;
        watcherBound = false;
        watchRegistration(registration);
      }
      await registration.update().catch(() => {});
      activateWaitingWorker();
    } catch (error) {
      console.warn("Website automatic update check failed:", error);
    } finally {
      checking = false;
    }
  }

  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (controlledAtStartup && !reloadStarted) {
      reloadStarted = true;
      location.reload();
      return;
    }
    controlledAtStartup = true;
  });

  navigator.serviceWorker.register("./service-worker.js?v=43", {
    updateViaCache: "none"
  }).then(reg => {
    registration = reg;
    watchRegistration(reg);
    inspect();
  }).catch(error => {
    console.warn("Website service worker registration failed:", error);
  });

  window.addEventListener("pageshow", inspect);
  window.addEventListener("online", inspect);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") inspect();
  });
  window.setInterval(inspect, 5 * 60 * 1000);

  // Compatibility note: the old KLT_SKIP_WAITING / "Update now" / "Later" approval banner is retired.
})();