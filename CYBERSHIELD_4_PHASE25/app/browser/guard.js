"use strict";

function values(domain) {
  const host = domain.replace(/^www\./, "");
  const parts = host.split(".");
  const digits = (host.match(/[0-9]/g) || []).length;
  return [host.length, parts.length, parts.at(-1).length,
    Math.max(...parts.map(p => p.length)), parts.at(-2).length, digits,
    Math.round(100 * digits / host.length), (host.match(/-/g) || []).length,
    new Set(host).size, (host.match(/[aeiou]/g) || []).length,
    Math.max(0, ...(host.match(/[0-9]+/g) || []).map(p => p.length))];
}

function estimate(domain, model) {
  const x = values(domain);
  let total = 0;
  for (let node of model.trees) {
    while (Array.isArray(node)) node = node[x[node[0]] <= node[1] ? 2 : 3];
    total += node;
  }
  return 1 / (1 + Math.exp(-total));
}

function analyse(value, model) {
  let text = value.trim();
  if (!text || text.length > 8192 || /[\x00-\x20\\\x7f]/.test(text))
    throw new Error("Adresse vide, trop longue ou ambiguë.");
  if (!text.includes("://")) text = "https://" + text;
  if (!/^https?:\/\/[^/?#]/i.test(text)) throw new Error("Utilisez une adresse HTTP ou HTTPS.");
  const url = new URL(text);
  const host = url.hostname.replace(/\.$/, "");
  const ip = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[");
  if (url.port === "0" || (!ip && (host.length > 253 ||
      !host.split(".").every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)))))
    throw new Error("Domaine invalide.");
  const flags = [];
  if (text.split("://")[1].split(/[/?#]/)[0].includes("@")) flags.push("Identifiant avant le domaine");
  const authority = text.slice(text.indexOf("://")+3).split(/[/?#]/)[0].split("@").pop();
  if (host.includes("xn--") && authority.split(".").some(label =>
    /\p{Script=Latin}/u.test(label) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(label)))
    flags.push("Alphabets mélangés dans le même libellé · risque de confusion visuelle");
  if (url.port && !ip) flags.push("Port web non standard");
  if (ip) flags.push("Adresse IP directe");
  if (host.includes("xn--")) flags.push("Nom internationalisé à vérifier");
  if (url.protocol === "http:") flags.push("Connexion HTTP non chiffrée");
  if (url.pathname.length + url.search.slice(1).length > 200) flags.push("Chemin ou paramètres très longs");
  if (/https?%3a|https?:\/\//i.test(url.hash)) flags.push("Autre adresse dans le fragment");
  if (/https?%3a|https?:\/\//i.test(url.search)) flags.push("Autre adresse dans les paramètres");
  if (!ip && !host.includes(".")) flags.push("Nom local sans domaine complet");
  // Only the published landing pages, never other projects on this shared host.
  const projectPage = url.origin==="https://oussamaouchefounedim-spec.github.io" &&
    /^\/(?:CyberShield|cybershield-downloads)(?:\/(?:en|ar|es))?\/?$/.test(url.pathname) &&
    !url.search && /^(?:#(?:tour|install|features|verify|faq|linux|guide))?$/.test(url.hash);
  const atypical = !ip && host.includes(".") && estimate(host,model) >= model.threshold;
  const advisory = atypical && projectPage && !flags.length;
  if(atypical && !advisory) flags.push("Profil de domaine atypique selon le modèle");
  return {host,flags,advisory};
}

let loaded;
function getModel() {
  return loaded ||= fetch(chrome.runtime.getURL("domain.json")).then(r => {
    if (!r.ok) throw new Error("Modèle absent");
    return r.json();
  });
}

if (typeof module !== "undefined") module.exports = {analyse,estimate};
