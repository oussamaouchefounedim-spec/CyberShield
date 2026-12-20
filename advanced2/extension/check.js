"use strict";
const el = id=>document.getElementById(id);
const raw = location.hash.slice(1);
function eventLog(event){chrome.runtime.sendMessage({cmd:"event",event}).catch(()=>{});}
el("leave").onclick=async()=>{
  eventLog("leave");
  const tab=await chrome.tabs.getCurrent();
  await chrome.tabs.remove(tab.id);
};
async function proceed(){
  el("allow").disabled=true;
  try {
    const r=await chrome.runtime.sendMessage({cmd:"allow"});
    if(!r?.ok) throw Error();
    location.replace(raw);
  } catch {
    el("state").textContent="Navigation suspendue";
    el("info").textContent="Autorisation limitée impossible. Quittez cet onglet.";
  }
}
(async()=>{
  try{
    if(window.top!==window || !/^https?:\/\//i.test(raw)) throw Error();
    const url=new URL(raw);
    el("host").textContent=url.hostname;
    const {host,flags}=analyse(raw,await getModel());
    el("host").textContent=host;
    if(raw==="http://test.invalid/"){
      el("state").textContent="Test local réussi";
      el("info").textContent="Exemple d’alerte HTTP. Aucune connexion au site. Cliquez sur Quitter le site.";
      el("flags").textContent=flags.join(" · ");
      return;
    }
    eventLog("checked");
    if(!flags.length) return proceed();
    eventLog("alert");
    el("state").textContent="Vérifiez ce site avant de continuer";
    el("state").className="warn";
    for(const text of flags){
      const li=document.createElement("li");li.textContent=text;el("flags").append(li);
    }
    el("info").textContent="Cette navigation est suspendue. Si vous ne reconnaissez pas le domaine, quittez le site.";
    if(url.username || url.password){
      el("info").textContent="Lien contenant des identifiants. Ouvrez directement le site officiel.";
      return;
    }
    el("allow").hidden=false;
    el("allow").onclick=()=>{eventLog("continue");proceed();};
  }catch{
    el("state").textContent="Adresse non vérifiée";
    el("info").textContent="Le contrôle a échoué. Par précaution, cette navigation reste suspendue.";
  }
})();
