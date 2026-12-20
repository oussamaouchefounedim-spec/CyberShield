'use strict'
function box(title,rows){let p=card(t(title));exportsFor(p,rows);table(p,rows);return p}
const proctitle='Processus|Processes|العمليات|Procesos'
page(proctitle,async()=>{
const d=await api('processes'),r=el(card(t(proctitle)),'div','','row'),s=select(r,d.filter(x=>x.Ref).map(x=>x.Ref))
for(let o of s.options)o.textContent=d.find(x=>x.Ref===o.value).Name+' · '+o.value
action(r,'Analyser le programme|Scan program|فحص البرنامج|Analizar programa','process_detail',()=>({ref:s.value}),rows=>box('SHA-256',rows).scrollIntoView())
action(r,'Créer un incident|Open incident|تسجيل حادثة|Crear incidente','open_case',()=>({ref:s.value}),rows=>box('ID',rows).scrollIntoView())
processControls(r,s);box(proctitle,d)})
const oldWatch=pages[4].render
pages[4].render=async()=>{await oldWatch();el(root.firstChild,'p','0 → 3 · '+t('Observation · inhabituel · suspect · probable|Observe · unusual · suspicious · probable|مراقبة · غير معتاد · مشبوه · محتمل|Observación · inusual · sospechoso · probable'))}
page('AMSI',()=>{
let p=card('Windows AMSI')
el(p,'p',t('Analyse ponctuelle sans exécution. Le fournisseur Windows peut utiliser le cloud selon ses paramètres.|On demand only. Windows provider cloud settings apply.|فحص عند الطلب. قد يستخدم مزود ويندوز السحابة.|Solo bajo demanda. El proveedor puede usar la nube.'))
action(p,'Test synthétique|Synthetic test|اختبار آمن|Prueba sintética','amsi',()=>({sample:true}),d=>box('AMSI',d))
btn(p,t('Script local|Local script|ملف محلي|Script local'),async()=>{if(confirm(t('Confier le contenu au fournisseur Windows ?|Send content to Windows provider?|تسليم المحتوى لمزود ويندوز؟|¿Entregar al proveedor Windows?')))box('AMSI',await api('amsi'))})})
pages[8].render=async()=>{box('TCP / UDP',await api('network'));box('UTC · TCP / UDP',await api('socket_history'))}
pages[11].render=async()=>{await usbView()}
const oldInventory=pages[9].render
pages[9].render=async()=>{await oldInventory();box('Windows · Defender',await api('posture'))}
page('Composants|Components|المكونات|Componentes',async()=>{
box('SHA-256',await api('components'));box('Δ',await api('component_events'))})
const homeView=pages[0].render
pages[0].render=async()=>{let id=epoch;await homeView();let v=await api('indicators');if(id!==epoch)return
let a=card(t('Activité locale|Local activity|النشاط المحلي|Actividad local'))
for(let [k,x] of Object.entries(v))line(a,tr(k),x)
await usbOverview(a)
if(v.Delta)msg.textContent=t('Composants modifiés|Modified components|مكونات معدلة|Componentes modificados')}
page('Investigation|Investigation|تحقيق|Investigación',async()=>{
let items=await api('cases'),p=box('ID',items)
if(!items.length){btn(p,t(proctitle),()=>view(18));return}
let r=el(p,'div','','row'),s=select(r,items.map(x=>x.Case))
action(r,runLabel,'investigate',()=>({id:s.value}),data=>{box('UTC',data.facts);let b=box('MiniLM',[data.analysis]);el(b,'p',t('Les hypothèses doivent être vérifiées. Une identité de processus absente ne permet aucune attribution.|Verify hypotheses. A missing process identity prevents attribution.|تحقق من الفرضيات. لا تنسب الحدث إلى عملية مجهولة.|Verifique las hipótesis. No atribuya un evento sin identidad de proceso.'))})})
const vaultView=pages[12].render
pages[12].render=async()=>{
let p=card(t('Exercice isolé · note synthétique uniquement|Isolated exercise · synthetic note only|تجربة معزولة على ملف اصطناعي|Ejercicio aislado con nota sintética'))
action(p,'Créer la note de test|Create test note|إنشاء ملف تجريبي|Crear nota','example',()=>({}),x=>{
let r=el(p,'div','','row');el(r,'span',x.ID)
for(let [op,label] of [['restore','Restaurer|Restore|استعادة|Restaurar'],['delete','Supprimer|Delete|حذف|Eliminar']])btn(r,t(label),async()=>{
let v=prompt(t('Saisir cet identifiant pour confirmer|Enter this ID to confirm|أدخل المعرف للتأكيد|Escriba el ID para confirmar')+' '+t(label)+' '+x.ID)
if(v!==x.ID)return
let data=await api('exercise',{action:op,id:x.ID,confirm:v});r.remove();table(p,data)
})})
await vaultView()}
function driveHealth(code){
 return t((['Bon état|Healthy|سليم|Buen estado','Avertissement|Warning|تحذير|Advertencia','Critique|Unhealthy|حرج|Crítico'])[code]||'Indisponible|Unavailable|غير متاح|No disponible')
}
function driveSize(n){
 const unit=n>=1e9?'gigabyte':'megabyte'
 return new Intl.NumberFormat(lang.value,{style:'unit',unit,maximumFractionDigits:2}).format(n/(unit==='gigabyte'?1e9:1e6))
}
