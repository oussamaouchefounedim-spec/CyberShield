"use strict";
const find = s => document.querySelector(s);
const toggle = find("#auto");
const permission = {permissions:["tabs"]};
let sequence = 0;
async function display(text) {
  const id = ++sequence;
  try {
    const {host,flags} = analyse(text, await getModel());
    if (id !== sequence) return;
    find("#state").textContent = flags.length ? "Adresse à vérifier" : "Aucun indice détecté";
    find("#state").style.color = flags.length ? "#ffbd72" : "#b6caff";
    find("#host").textContent = host;
    find("#flags").replaceChildren(...flags.map(f => {
      const item = document.createElement("li");
      item.textContent = f;
      return item;
    }));
  } catch {
    if (id !== sequence) return;
    find("#state").textContent = "Adresse non analysée";
    find("#host").textContent = "Collez une adresse HTTP ou HTTPS valide.";
    find("#flags").replaceChildren();
  }
}
find("form").addEventListener("submit", e => {
  e.preventDefault();
  display(find("input[type=text]").value);
});
toggle.onchange = async () => {
  try {
    if (toggle.checked) await chrome.permissions.request(permission);
    else await chrome.permissions.remove(permission);
  } finally { toggle.checked = await chrome.permissions.contains(permission); }
};
chrome.permissions.contains(permission).then(value => toggle.checked = value);
chrome.tabs.query({active:true,currentWindow:true}).then(([tab]) => {
  if (!sequence) display(tab?.url || "");
});
