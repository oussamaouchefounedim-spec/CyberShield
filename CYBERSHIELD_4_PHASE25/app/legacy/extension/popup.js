"use strict";
const find = s => document.querySelector(s);
let seq=0;
async function display(text,source="Lien saisi"){
  const n=++seq;
  find("#source").textContent=source;
  try{
    const {host,flags,advisory}=analyse(text,await getModel());
    if(n!==seq)return;
    find("#state").textContent=flags.length?"Adresse à vérifier":advisory?"Page du projet CyberShield":"Aucun indice détecté";
    find("#state").className=flags.length?"warn":"";
    find("#host").textContent=host;
    const notes=advisory?["Nom atypique selon le modèle. Ce seul indice ne bloque pas cette page. Contenu non vérifié."]:flags;
    find("#flags").replaceChildren(...notes.map(f=>{let li=document.createElement("li");li.textContent=f;return li;}));
  }catch{
    if(n!==seq)return;
    find("#state").textContent="Adresse non analysée";
    find("#host").textContent="Collez un lien HTTP ou HTTPS.";
    find("#flags").replaceChildren();
  }
}
find("form").onsubmit=e=>{e.preventDefault();display(find("input[type=text]").value);};
async function currentSite(){
  const request=++seq;
  const [tab]=await chrome.tabs.query({active:true,currentWindow:true}).catch(()=>[]);
  if(request!==seq)return;
  const gate=chrome.runtime.getURL("check.html#");
  const url=tab?.url||"";
  return display(url.startsWith(gate)?url.slice(gate.length):/^https?:/i.test(url)?url:"","Onglet actif");
}
find("#current").onclick=currentSite;
currentSite();
const result = find("#message");
const paste = find("#paste");
const mailButton = find("#mail");
const review = find("#review");
function showResult(text) {
  result.textContent = text;
  result.scrollTop = 0;
  result.scrollIntoView({block:"nearest"});
}
async function inspectMail(manual) {
  mailButton.disabled = review.disabled = true;
  showResult("Analyse locale…");
  try {
    let data;
    if(manual) {
      if(!paste.value.trim())return showResult("Collez d’abord le texte à analyser.");
      data = pastedMessage(paste.value);
    } else {
      const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
      if(!tab?.url)return showResult("Onglet inaccessible. Ouvrez votre message puis cliquez à nouveau sur l’icône de CyberShield.");
      const url=new URL(tab.url);
      if(url.protocol!=="https:"||!mailHost(url.hostname))return showResult("Ouvrez Gmail ou Outlook Web, ou utilisez « Analyser du texte collé » ci-dessous.");
      try {
        const [r]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:readMessage});
        data=r?.result;
      } catch {
        return showResult("Lecture refusée. Vérifiez l’accès de CyberShield à cette messagerie dans le menu Extensions, puis rechargez l’onglet.");
      }
      if(!data)return showResult("Message non identifié. Dépliez le message, sélectionnez quelques mots dans son corps et relancez l’analyse. Sinon, collez son texte ci-dessous.");
    }
    showResult(mailReport(data,await getModel()));
    chrome.runtime.sendMessage({cmd:"mail"}).catch(()=>{});
  } catch {
    showResult("Analyse impossible. Vérifiez le modèle local dans Configuration et diagnostic.");
  } finally {
    mailButton.disabled = review.disabled = false;
  }
}
mailButton.onclick=()=>inspectMail(false);
review.onclick=()=>inspectMail(true);
find("#clear").onclick=()=>{paste.value="";result.textContent="";paste.focus();};
