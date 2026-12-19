"use strict";
const find = s => document.querySelector(s);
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
    await chrome.runtime.sendMessage({cmd:"mail"});
  }catch{out.textContent="Ouvrez un seul message dans Gmail ou Outlook Web. Si la vue est incompatible, utilisez un fichier .eml dans CyberShield.";}
};
