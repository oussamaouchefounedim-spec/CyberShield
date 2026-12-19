"use strict";
const dnr = chrome.declarativeNetRequest;
const origins = ["http://*/*","https://*/*"];
const gate = chrome.runtime.getURL("check.html");
const popup = chrome.runtime.getURL("popup.html");
const mainRule = {
  id:1, priority:1,
  action:{type:"redirect",redirect:{regexSubstitution:gate+"#\\1"}},
  condition:{regexFilter:"^(https?://.*)$",resourceTypes:["main_frame"],requestMethods:["get"]}
};
let hostPort, idleTimer;
function notify(event) {
  // Reuse a single host process for bursts. Never pass a URL or mail content.
  return new Promise(resolve=>{
    try {
      if(!hostPort){
        const port=chrome.runtime.connectNative("com.cybershield.local");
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
      current.pending.push(resolve);
      current.port.postMessage({event});
      clearTimeout(idleTimer);
      idleTimer=setTimeout(()=>{
        if(hostPort===current)hostPort=null;
        current.port.disconnect();
        for(const done of current.pending)done(null);
      },10000);
    }catch{resolve(null);}
  });
}
async function status() {
  const active = (await dnr.getDynamicRules()).some(r=>r.id===1)
    && await chrome.permissions.contains({origins});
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
  url.hash="";
  const regexFilter="^"+url.href.replace(/[.*+?^$(){}|[\]\\]/g,"\\$&")+"$";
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
chrome.webRequest.onSendHeaders.addListener(e=>revoke(e.tabId),{urls:origins,types:["main_frame"]});
chrome.permissions.onRemoved.addListener(p=>{if(p.origins?.length) toggle(false);});
chrome.runtime.onStartup.addListener(status);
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
      if(msg.cmd==="bridge") return {app:await Promise.race([
        notify("status"),new Promise(resolve=>setTimeout(()=>resolve(null),3000))
      ])};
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
