"use strict";
importScripts("guard.js");

async function badge(tabId, url) {
  try {
    let warning = false;
    if (url && /^https?:\/\//i.test(url) && await chrome.permissions.contains({permissions:["tabs"]})) {
      warning = analyse(url, await getModel()).flags.length > 0;
    }
    await chrome.action.setBadgeBackgroundColor({tabId, color:"#a34212"});
    await chrome.action.setBadgeText({tabId, text:warning ? "!" : ""});
  } catch {
    await chrome.action.setBadgeText({tabId, text:""}).catch(() => {});
  }
}
chrome.tabs.onUpdated.addListener((id, change, tab) => {
  if (change.url || change.status === "complete") badge(id, tab.url);
});
async function refresh() {
  for (const t of await chrome.tabs.query({})) await badge(t.id,t.url);
}
chrome.permissions.onAdded.addListener(refresh);
chrome.permissions.onRemoved.addListener(refresh);
chrome.runtime.onStartup.addListener(refresh);
