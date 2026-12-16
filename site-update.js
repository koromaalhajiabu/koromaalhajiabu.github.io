/* Safe update coordinator for the Koroma Leone Tech public website. */
(() => {
  "use strict";
  if (!("serviceWorker" in navigator) || !window.isSecureContext) return;

  let registration = null, registrationWatcherBound = false, waiting = null, applyRequested = false, dismissed = false;
  let panel, applyButton, laterButton;

  function showUpdate(worker) {
    if (dismissed || applyRequested) return;
    waiting = worker || registration?.waiting;
    if (!waiting) return;
    if (!panel) {
      const style = document.createElement("style");
      style.textContent = `
        #klt-site-update{position:fixed;z-index:10050;left:14px;right:14px;bottom:calc(14px + env(safe-area-inset-bottom,0px));width:min(620px,calc(100% - 28px));margin:auto;padding:14px 15px;border:1px solid rgba(48,197,139,.38);border-radius:15px;background:#0c2534;color:#f2f7f8;box-shadow:0 18px 48px rgba(0,0,0,.34);font:12px/1.5 system-ui,sans-serif;display:flex;align-items:center;justify-content:space-between;gap:13px}
        #klt-site-update[hidden]{display:none}#klt-site-update strong{display:block;font-size:13px;margin-bottom:3px}#klt-site-update p{margin:0;color:#c8d7de}
        #klt-site-update-actions{display:flex;gap:7px;flex:0 0 auto}#klt-site-update-actions button{min-height:38px;padding:8px 11px;border-radius:9px;font:800 11px system-ui;cursor:pointer}
        #klt-site-update-now{border:0;background:#39c58f;color:#062719}#klt-site-update-later{border:1px solid rgba(255,255,255,.2);background:transparent;color:#edf4f6}
        @media(max-width:560px){#klt-site-update{align-items:stretch;flex-direction:column}#klt-site-update-actions button{flex:1}}
      `;
      document.head.appendChild(style);
      panel = document.createElement("section");
      panel.id = "klt-site-update";
      panel.hidden = true;
      panel.setAttribute("role","status");
      panel.setAttribute("aria-live","polite");
      const copy = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = "A Koroma Leone Tech website update is ready";
      const note = document.createElement("p");
      note.textContent = "Save your current work, then apply the update when convenient.";
      copy.append(title,note);
      const actions = document.createElement("div");
      actions.id = "klt-site-update-actions";
      applyButton = document.createElement("button");
      applyButton.id = "klt-site-update-now";
      applyButton.type = "button";
      applyButton.textContent = "Update now";
      laterButton = document.createElement("button");
      laterButton.id = "klt-site-update-later";
      laterButton.type = "button";
      laterButton.textContent = "Later";
      actions.append(applyButton,laterButton);
      panel.append(copy,actions);
      document.body.appendChild(panel);
      applyButton.addEventListener("click",() => {
        if (!waiting) return;
        if (!window.confirm("Apply this website update and reload now? Save any unfinished work first.")) return;
        applyRequested = true;
        applyButton.disabled = true;
        applyButton.textContent = "Updating…";
        waiting.postMessage({type:"KLT_SKIP_WAITING"});
      });
      laterButton.addEventListener("click",() => { dismissed = true; panel.hidden = true; });
    }
    panel.hidden = false;
  }

  function activateFirstInstall(worker) {
    if (worker && !navigator.serviceWorker.controller) worker.postMessage({type:"KLT_SKIP_WAITING"});
  }

  async function inspect() {
    try {
      if (!registration) registration = await navigator.serviceWorker.getRegistration(location.href);
      if (!registration) return;
      if (!registrationWatcherBound) {
        registrationWatcherBound = true;
        registration.addEventListener("updatefound",() => {
        const installing = registration.installing;
        if (!installing) return;
        installing.addEventListener("statechange",() => {
          if (installing.state !== "installed") return;
          if (navigator.serviceWorker.controller) showUpdate(registration.waiting || installing);
          else activateFirstInstall(registration.waiting || installing);
        });
        });
      }
      if (registration.waiting) {
        if (navigator.serviceWorker.controller) showUpdate(registration.waiting);
        else activateFirstInstall(registration.waiting);
      }
      await registration.update().catch(() => {});
      if (registration.waiting) {
        if (navigator.serviceWorker.controller) showUpdate(registration.waiting);
        else activateFirstInstall(registration.waiting);
      }
    } catch (error) { console.warn("Website update check failed:",error); }
  }

  navigator.serviceWorker.addEventListener("controllerchange",() => {
    if (applyRequested) location.reload();
  });
  navigator.serviceWorker.register("./service-worker.js?v=40",{updateViaCache:"none"})
    .then(reg => { registration = reg; inspect(); })
    .catch(error => console.warn("Website service worker registration failed:",error));
  document.addEventListener("visibilitychange",() => {
    if (document.visibilityState === "visible") inspect();
  });
  window.setInterval(() => {
    if (document.visibilityState === "visible") inspect();
  },5*60*1000);
})();
