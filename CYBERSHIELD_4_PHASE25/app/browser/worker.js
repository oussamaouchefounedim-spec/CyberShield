"use strict";
importScripts("guard.js");
const dnr = chrome.declarativeNetRequest;
const origins = ["http://*/*","https://*/*"];
const gate = chrome.runtime.getURL("check.html");
const popup = chrome.runtime.getURL("popup.html");
const mainRule = {
  id:1, priority:1,
  action:{type:"redirect",redirect:{regexSubstitution:gate+"#\\1"}},
  condition:{regexFilter:"^(https?://.*)$",resourceTypes:["main_frame"],requestMethods:["get"]}
};
let hostPort, idleTimer, diagnostic;
async function checkLink() {
  const app=await Promise.race([
    notify({event:await status()?"active_test":"status",url:"http://test.invalid/"}),
    new Promise(resolve=>setTimeout(()=>resolve(null),8000))
  ]);
  if(!app?.alert || !/^[a-f0-9]{32}$/.test(app.challenge))return {app:null};
  const ack=await Promise.race([notify({ack:app.challenge}),new Promise(resolve=>setTimeout(()=>resolve(null),5000))]);
  return {app:ack?.ok?app:null};
}
function notify(event) {
  // Only the fixed diagnostic URL crosses the native boundary.
  return new Promise(resolve=>{
    try {
      if(!hostPort){
        const port=chrome.runtime.connectNative("com.cybershield.lab24");
        const pending=[];
        port.onMessage.addListener(data=>pending.shift()?.(data));
        port.onDisconnect.addListener(()=>{
          void chrome.runtime.lastError;
          if(hostPort?.port===port)hostPort=null;
          for(const done of pending)done(null);
        });
        hostPort={port,pending};
      }
      const current=hostPort;
      if(current.pending.length>=16){resolve(null);return;}
      current.pending.push(resolve);
      current.port.postMessage(typeof event==="string"?{event}:event);
      clearTimeout(idleTimer);
      idleTimer=setTimeout(()=>{
        if(hostPort===current)hostPort=null;
        current.port.disconnect();
        for(const done of current.pending)done(null);
      },10000);
    }catch{resolve(null);}
  });
}
async function isActive() {
  return (await dnr.getDynamicRules()).some(r=>r.id===1)
    && await chrome.permissions.contains({origins});
}
async function status() {
  const active=await isActive();
  await chrome.action.setBadgeBackgroundColor({color:active?"#137362":"#475569"});
  await chrome.action.setBadgeText({text:active?"ON":""});
  return active;
}
async function toggle(on) {
  if(on && !await chrome.permissions.contains({origins})) throw Error("Permission requise");
  await dnr.updateDynamicRules({removeRuleIds:[1],addRules:on?[mainRule]:[]});
  if(!on) {
    const rules=await dnr.getSessionRules();
    await dnr.updateSessionRules({removeRuleIds:rules.map(r=>r.id)});
  }
  const enabled=await status();
  for(const tab of await chrome.tabs.query({})) {
    if(enabled && /^https?:/i.test(tab.url || "")) inspectTab(tab.id,tab.url).catch(()=>{});
    else resetBadge(tab.id).catch(()=>{});
  }
  notify(enabled?"enabled":"disabled");
  return enabled;
}
function ruleId(tabId){return tabId+10;}
async function revoke(tabId) {
  if(tabId<0) return;
  await dnr.updateSessionRules({removeRuleIds:[ruleId(tabId)]});
  await chrome.alarms.clear("revoke-"+tabId);
}
async function permit(tabId,raw) {
  const url=new URL(raw);
  if(!["https:","http:"].includes(url.protocol)||url.username||url.password) throw Error("Invalid destination");
  // Chromium can include the fragment in the rule match. Match only the
  // reviewed fragment or the identical request without a fragment.
  const escape=value=>value.replace(/[.*+?^$(){}|[\]\\]/g,"\\$&");
  const fragment=url.href.slice(url.href.split("#")[0].length);
  url.hash="";
  const regexFilter="^"+escape(url.href)+(fragment?"("+escape(fragment)+")?":"")+"$";
  const id=ruleId(tabId);
  await chrome.alarms.create("revoke-"+tabId,{when:Date.now()+15000});
  await dnr.updateSessionRules({removeRuleIds:[id], addRules:[{
    id,priority:5,action:{type:"allow"},
    condition:{regexFilter,isUrlFilterCaseSensitive:true,tabIds:[tabId],resourceTypes:["main_frame"],requestMethods:["get"]}
  }]});
}
chrome.alarms.onAlarm.addListener(a=>{
  if(a.name.startsWith("revoke-")) revoke(Number(a.name.slice(7)));
});
chrome.tabs.onRemoved.addListener(id=>revoke(id));
// Tab updates also cover History API and fragment changes with no network request.
// No URLs are persisted or sent to the desktop connector.
async function resetBadge(tabId) {
  await chrome.action.setBadgeText({tabId,text:null});
  await chrome.action.setTitle({tabId,title:"CyberShield"});
}
async function inspectTab(tabId,url) {
  if(!await isActive())return;
  let warning=true, title="Adresse non vérifiée";
  try {
    const report=analyse(url,await getModel());
    warning=report.flags.length>0;
    title=warning?"Adresse à vérifier · "+report.flags[0]:report.advisory?"Page du projet · nom atypique":"Aucun indice détecté";
  } catch {}
  if((await chrome.tabs.get(tabId)).url!==url || !await isActive())return;
  await chrome.action.setBadgeBackgroundColor({tabId,color:warning?"#b54514":"#137362"});
  await chrome.action.setBadgeText({tabId,text:warning?"!":"ON"});
  await chrome.action.setTitle({tabId,title:"CyberShield · "+title});
}
chrome.tabs.onUpdated.addListener((tabId,change,tab)=>{
  if(change.url && /^https?:/i.test(change.url)){
    revoke(tabId).catch(()=>{});
    inspectTab(tabId,change.url).catch(()=>{});
  } else if(change.status==="complete" && /^https?:/i.test(tab.url||"")){
    revoke(tabId).catch(()=>{});
  }
});
chrome.permissions.onRemoved.addListener(p=>{if(p.origins?.length) toggle(false);});
chrome.runtime.onStartup.addListener(()=>{
  if(!diagnostic)diagnostic=checkLink().finally(()=>{ diagnostic=null; });
  diagnostic.catch(()=>{});
});
chrome.runtime.onInstalled.addListener(({reason})=>{
  status();
  if(reason==="install")chrome.runtime.openOptionsPage().catch(()=>{});
});
chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
  if(sender.id!==chrome.runtime.id)return;
  (async()=>{
    if(sender.url===popup || sender.url===chrome.runtime.getURL("setup.html")) {
      if(msg.cmd==="state") {
        const active=await status();
        return {active};
      }
      if(msg.cmd==="bridge") {
        // The setup page and the popup may open at the same time.
        // Share one challenge until the acknowledgement is complete.
        if(!diagnostic)diagnostic=checkLink().finally(()=>{ diagnostic=null; });
        return diagnostic;
      }
      if(msg.cmd==="set") return {active:await toggle(msg.on===true)};
      if(msg.cmd==="mail") { await notify("mail");return {}; }
    }
    if(sender.url?.split("#")[0]===gate && sender.tab && sender.frameId===0){
      if(msg.cmd==="allow") {
        if(sender.tab.url!==sender.url)throw Error("Stale tab");
        await permit(sender.tab.id,sender.url.slice(gate.length+1));
        return {ok:true};
      }
      if(msg.cmd==="event" && ["checked","alert","continue","leave"].includes(msg.event)) {
        await notify(msg.event);return {};
      }
    }
    throw Error("Unknown request");
  })().then(reply,()=>reply({error:true}));
  return true;
});

