/* Customer-safe update manager: never reload while a customer is browsing. */
(() => {
  "use strict";
  if (!("serviceWorker" in navigator) || !window.isSecureContext) return;

  let registration = null;
  let checking = false;
  let applyRequested = false;
  let notice = null;

  function showUpdateNotice() {
    if (notice || !registration || !registration.waiting) return;
    const box = document.createElement("aside");
    box.setAttribute("role", "status");
    box.setAttribute("aria-live", "polite");
    box.style.cssText = "position:fixed;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom,0px));z-index:2147483600;max-width:520px;margin:0 auto;padding:13px 14px;border:1px solid #d8e5dc;border-radius:14px;background:#fff;color:#173528;box-shadow:0 8px 30px rgba(0,0,0,.2);font:14px/1.45 system-ui,-apple-system,Segoe UI,Arial,sans-serif";
    const title = document.createElement("strong");
    title.textContent = "A website update is ready";
    title.style.cssText = "display:block;margin-bottom:4px;font-size:14px";
    const message = document.createElement("span");
    message.textContent = "You can keep browsing. The page will not refresh unless you choose to update.";
    message.style.display = "block";
    message.style.marginBottom = "10px";
    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;gap:8px;flex-wrap:wrap";
    const update = document.createElement("button");
    update.type = "button";
    update.textContent = "Update now";
    update.style.cssText = "border:0;border-radius:8px;padding:9px 13px;background:#087653;color:#fff;font-weight:800";
    const later = document.createElement("button");
    later.type = "button";
    later.textContent = "Keep browsing";
    later.style.cssText = "border:1px solid #cbd8d0;border-radius:8px;padding:9px 13px;background:#f4f7f5;color:#173528;font-weight:700";
    update.addEventListener("click", () => {
      applyRequested = true;
      update.disabled = true;
      update.textContent = "Updating…";
      const worker = registration && registration.waiting;
      if (worker) worker.postMessage({ type: "KLT_SKIP_WAITING" });
      else location.reload();
    });
    later.addEventListener("click", () => {
      box.remove();
      notice = null;
    });
    actions.append(update, later);
    box.append(title, message, actions);
    document.body.appendChild(box);
    notice = box;
  }

  function inspectWaiting() {
    if (registration && registration.waiting) {
      if (!navigator.serviceWorker.controller) {
        registration.waiting.postMessage({ type: "KLT_SKIP_WAITING" });
      } else {
        showUpdateNotice();
      }
    }
  }

  function watch(reg) {
    registration = reg;
    inspectWaiting();
    reg.addEventListener("updatefound", () => {
      const installing = reg.installing;
      if (!installing) return;
      installing.addEventListener("statechange", () => {
        if (installing.state === "installed") inspectWaiting();
      });
    });
  }

  async function check() {
    if (checking || !navigator.onLine || document.visibilityState === "hidden") return;
    checking = true;
    try {
      if (!registration) {
        registration = await navigator.serviceWorker.getRegistration(location.href);
        if (registration) watch(registration);
      }
      if (registration) {
        await registration.update().catch(() => {});
        inspectWaiting();
      }
    } catch (error) {
      console.warn("Safe update check failed:", error);
    } finally {
      checking = false;
    }
  }

  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (applyRequested) location.reload();
  });

  navigator.serviceWorker.register("./service-worker.js?v=45", { updateViaCache: "none" })
    .then(reg => { watch(reg); check(); })
    .catch(error => console.warn("Service worker registration failed:", error));

  window.addEventListener("pageshow", check);
  window.addEventListener("online", check);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") check();
  });
  window.setInterval(check, 30 * 60 * 1000);
})();