"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const control = byId("auto");
  const notice = byId("notice");
  const permission = {origins:["http://*/*","https://*/*"]};
  const send = msg => chrome.runtime.sendMessage(msg);
  async function refresh() {
    try {
      const state = await send({cmd:"state"});
      if(typeof state?.active !== "boolean") throw Error();
      control.checked = state.active;
      control.disabled = false;
      notice.textContent = state.active ? "Analyse automatique activée" : "Mode manuel · analyse automatique désactivée";
      if(byId("rights")) byId("rights").textContent =
        await chrome.permissions.contains(permission) ? "Accès HTTP et HTTPS autorisé" : "Accès aux sites non accordé. Cochez Analyse automatique pour le demander.";
    } catch {
      control.disabled = true;
      notice.textContent = "Service indisponible. Rechargez CyberShield dans le gestionnaire des extensions.";
    }
  }
  async function diagnose() {
    refresh();
    byId("app").textContent = "Vérification de la liaison…";
    send({cmd:"bridge"}).catch(()=>null).then(r=>{
      byId("app").textContent = r?.app?.ok && r.app.version==="4.0.24" && r.app.alert===true ? "Application locale liée · alerte test.invalid reçue" : "Mode autonome · connecteur local non joignable";
    });
    if(!byId("model"))return;
    try {
      const model = await getModel();
      if(!Number.isFinite(estimate("example.org", model)))throw Error();
      byId("model").textContent = "Modèle local opérationnel";
      byId("test").disabled = false;
    } catch {
      byId("model").textContent = "Modèle absent ou invalide. Extrayez à nouveau l’archive complète.";
    }
  }
  control.onchange = async () => {
    const on = control.checked;
    control.disabled = true;
    try {
      if(on && !await chrome.permissions.request(permission))throw Error();
      const state = await send({cmd:"set",on});
      if(state?.active !== on) throw Error();
      if(!on) await chrome.permissions.remove(permission);
      await refresh();
    } catch {
      await refresh();
      notice.textContent += " · Modification impossible. Vérifiez les autorisations de l’extension.";
    }
  };
  if(byId("setup"))byId("setup").onclick = () => chrome.runtime.openOptionsPage();
  if(byId("retry"))byId("retry").onclick = diagnose;
  if(byId("test"))byId("test").onclick = () => chrome.tabs.create({url:chrome.runtime.getURL("check.html#http://test.invalid/")});
  diagnose();
})();

