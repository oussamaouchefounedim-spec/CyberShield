"use strict";
function mailHost(host){
  return ["mail.google.com","outlook.live.com","outlook.office.com","outlook.office365.com","outlook.cloud.microsoft"].includes(host);
}
// Executed only by an explicit click, in an isolated extension world.
function readMessage(){
  if(location.protocol!=="https:"||!["mail.google.com","outlook.live.com","outlook.office.com","outlook.office365.com","outlook.cloud.microsoft"].includes(location.hostname))return null;
  const selector=location.hostname==="mail.google.com"?"div.a3s.aiL,div.a3s.aXjCH":"[data-testid='message-body'],div[aria-label='Message body'],div[aria-label='Corps du message'],div.allowTextSelection[role='document']";
  const visible=[...document.querySelectorAll(selector)].filter(n=>n.getClientRects().length&&n.getAttribute("contenteditable")!=="true");
  const bodies=visible.filter(el=>!visible.some(other=>other!==el&&el.contains(other)));
  if(bodies.length!==1)return null;
  const root=bodies[0];
  const text=root.innerText;
  const links=[...root.querySelectorAll("a[href]")].filter(a=>/^https?:/i.test(a.href));
  return {text:text.slice(0,60000),partial:text.length>60000||links.length>50,
          links:links.slice(0,50).map(a=>[a.href.slice(0,8193),a.innerText.trim().slice(0,500)])};
}
function mailReport(data,model){
  const warnings=new Set();
  if(/urgent|immédiatement|suspendu|dernier rappel|immediately|suspended|within 24/i.test(data.text))warnings.add("Pression ou urgence");
  if(/mot de passe|password|carte bancaire|code de vérification|verification code|virement|bank account/i.test(data.text))warnings.add("Mention de données sensibles ou de paiement");
  for(const [href,caption] of data.links){
    try{
      const {host,flags}=analyse(href,model);
      if(/^https?:\/\//i.test(caption)&&new URL(caption).hostname!==host)warnings.add("Domaine affiché différent de la destination");
      for(const f of flags)warnings.add(host.slice(0,90)+" • "+f);
    }catch{warnings.add("Lien non vérifiable");}
  }
  return "Corps du message • "+data.links.length+" lien(s) examiné(s)"+(data.partial?" • Analyse partielle":"")+"\n"+
    (warnings.size?[...warnings].slice(0,10).map(f=>"• "+f).join("\n"):"Aucun indice détecté.")+
    "\nL’expéditeur et les pièces jointes ne sont pas authentifiés.";
}
if(typeof module!=="undefined")module.exports={mailHost,readMessage,mailReport};
