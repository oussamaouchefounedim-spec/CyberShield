"use strict";
const find = s => document.querySelector(s);
const toggle = find("#auto");
const permission = {origins:["http://*/*","https://*/*"]};
const send = data => chrome.runtime.sendMessage(data);
let seq=0;
async function display(text){
  const n=++seq;
  try{
    const {host,flags}=analyse(text,await getModel());
    if(n!==seq)return;
    find("#state").textContent=flags.length?"Adresse à vérifier":"Aucun indice détecté";
    find("#state").className=flags.length?"warn":"";
    find("#host").textContent=host;
    find("#flags").replaceChildren(...flags.map(f=>{let li=document.createElement("li");li.textContent=f;return li;}));
  }catch{
    if(n!==seq)return;
    find("#state").textContent="Adresse non analysée";
    find("#host").textContent="Collez un lien HTTP ou HTTPS.";
    find("#flags").replaceChildren();
  }
}
find("form").onsubmit=e=>{e.preventDefault();display(find("input[type=text]").value);};
async function refresh(){
  const state=await send({cmd:"state"});
  toggle.checked=!!state.active;
  toggle.disabled=false;
  find("#app").textContent=state.app?.ok?"● Application liée · compteurs synchronisés":"Mode autonome · liaison disponible dans l’application";
}
toggle.onchange=async()=>{
  const on=toggle.checked;
  toggle.disabled=true;
  try{
    if(on && !await chrome.permissions.request(permission))throw Error();
    const r=await send({cmd:"set",on});
    if(r?.active!==on)throw Error();
    if(!on)await chrome.permissions.remove(permission);
    find("#notice").textContent=on?"Protection activée":"Protection arrêtée";
  }catch{find("#notice").textContent="Modification refusée ou indisponible.";}
  await refresh();
};
refresh();
chrome.tabs.query({active:true,currentWindow:true}).then(([tab])=>{if(!seq)display(tab?.url||"");});
find("#mail").onclick=async()=>{
  const out=find("#message");
  out.textContent="Analyse locale…";
  try{
    const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
    const url=new URL(tab.url);
    if(url.protocol!=="https:"||!mailHost(url.hostname))throw Error();
    const [r]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:readMessage});
    if(!r.result)throw Error();
    out.textContent=mailReport(r.result,await getModel());
    await send({cmd:"mail"});
  }catch{out.textContent="Ouvrez un seul message dans Gmail ou Outlook Web. Si la vue est incompatible, utilisez un fichier .eml dans CyberShield.";}
};
