'use strict'
const $=s=>document.querySelector(s), root=$('article'), pages=[], lang=$('#lang'), msg=$('#msg')
let session=location.hash.slice(1), current=0,timer,epoch=0
history.replaceState(null,'','/')
const t=s=>s.split('|')[lang.selectedIndex]||s.split('|')[0]
function el(parent,tag,label='',cls=''){let e=document.createElement(tag);e.textContent=label;e.className=cls;parent.append(e);return e}
function btn(p,label,fn,cls=''){let b=el(p,'button',label,cls);b.onclick=async()=>{b.disabled=true;try{await fn()}catch(err){msg.textContent=err.message}finally{b.disabled=false}};return b}
function card(label,cls=''){let p=el(root,'section','',cls);if(label)el(p,'h2',label);return p}
function line(p,l,v){let a=el(p,'div',tr(l),'line');el(a,'b',tr(v)??'—')}
async function api(op,args={}){const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Session':session},body:JSON.stringify({op,...args})})
if(!res.ok)throw Error(t('Action refusée ou indisponible|Unavailable or refused|غير متاح|Acción no disponible')+' · '+res.status);return res.json()}
function page(label,render){pages.push({label,render})}
async function view(i){clearInterval(timer);current=i;epoch++;root.replaceChildren();msg.textContent=''
document.documentElement.dir=lang.value==='ar'?'rtl':'ltr';document.documentElement.lang=lang.value
$('h1').textContent=t(pages[i].label);navigation(i)
$('#search').placeholder=t('Rechercher une page ou filtrer le tableau|Search pages or filter rows|بحث|Buscar página o filtrar')
$('#search').value='';try{await pages[i].render()}catch(e){msg.textContent=e.message}}
$('#theme').onclick=()=>document.body.classList.toggle('dark')
lang.onchange=()=>view(current)
$('#search').oninput=e=>document.querySelectorAll('nav button,tbody tr').forEach(x=>x.style.display=x.textContent.toLowerCase().includes(e.target.value.toLowerCase())?'':'none')
function chart(p,days){let ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 560 220');p.append(svg)
function add(tag,attrs,label=''){let e=document.createElementNS(ns,tag);for(let k in attrs)e.setAttribute(k,attrs[k]);e.textContent=label;svg.append(e)}
let max=Math.max(1,...days.map(d=>d[1]));days.forEach(([date,n],i)=>{let x=40*i+6,h=155*n/max;add('rect',{x,y:182-h,width:26,height:h,rx:5});add('text',{x,y:173-h},n);add('text',{x,y:205},date.slice(5))})}
page('Vue d’ensemble|Overview|نظرة عامة|Resumen',async()=>{
let id=epoch,d=await api('dashboard');if(id!==epoch)return
let h=card('','hero');el(h,'img').src='/icon.svg';let a=el(h,'div');el(a,'h2',t('Console locale|Local console|وحدة محلية|Consola local'));el(a,'div',t('Surveillance de la console · dossiers actifs|Console monitoring · active folders|المجلدات النشطة|Carpetas activas')+' : '+d.watch)
let labels=['Fichiers analysés|Scanned files|ملفات مفحوصة|Archivos analizados','Indices ≥ 40|Indicators ≥ 40|مؤشرات ≥ 40|Indicadores ≥ 40','Incidents|Incidents|الحوادث|Incidentes','Quarantaine|Quarantine|الحجر|Cuarentena']
d.stats.forEach((v,i)=>{let p=card('','metric');el(p,'div',t(labels[i]));el(p,'strong',v===null?'—':(v+(d.console[i]&&i<2?d.console[i]:0)).toLocaleString(lang.value))})
let p=card(t('Analyses lancées · 14 jours UTC|Scans · 14 days UTC|الفحوصات · 14 يوم|Análisis · 14 días UTC'),'wide');chart(p,d.days)
line(p,t('Dernière analyse D|Last D scan|آخر فحص|Último análisis D'),d.last);line(p,t('Console|Console|الوحدة|Consola'),d.console[2]);btn(p,t('Actualiser|Refresh|تحديث|Actualizar'),()=>view(0))
p=card(t('Contrôles locaux|Local checks|الفحوصات المحلية|Controles locales'),'side');for(let [k,v] of Object.entries(d.models))line(p,k,v)
line(p,'SQLite · D',d.sqlite);line(p,t('Règles D · version|D rules version|إصدار القواعد|Reglas D'),d.rules);line(p,'Windows · notifications',t('Non vérifiées|Unverified|غير مؤكدة|Sin verificar'));el(p,'p',t('Un indice ne confirme pas une menace. — indique une donnée indisponible.|Indicators do not confirm threats. — means unavailable.|المؤشر ليس تأكيدا|Los indicios no confirman amenazas.'))
let series=await api('charts');if(id!==epoch)return
let names=['Types de fichiers|File types|أنواع الملفات|Tipos de archivo','Motifs ≥ 40|Reasons ≥ 40|الأسباب|Motivos','Alertes|Alerts|تنبيهات|Alertas','Écritures|Writes|كتابة|Escrituras','Historique ≥ 40|History ≥ 40|السجل|Historial']
Object.values(series).forEach((list,i)=>{let b=card(t(names[i])+' · Console',i%2?'side':'wide');if(!list.length)el(b,'p','—');for(let [k,v] of list){line(b,k,v);let bar=el(b,'progress');bar.max=Math.max(...list.map(x=>x[1]));bar.value=v}})
})

async function start(){try{session=await api('start');let prefs=await api('settings');if(prefs.lang)lang.value=prefs.lang;document.body.classList.toggle('dark',!!prefs.dark);await view(0)}catch(e){msg.textContent=t('Session expirée · Relancer CyberShield|Session expired · Restart CyberShield|انتهت الجلسة · أعد التشغيل|Sesión caducada · Reinicie CyberShield')}}
window.addEventListener('DOMContentLoaded',start)
function table(p,rows){if(!rows.length){el(p,'p',t('Aucune donnée|No records|لا بيانات|Sin datos'));return}
let k=[...new Set(rows.flatMap(r=>Object.keys(r)))],a=el(p,'table'),head=el(el(a,'thead'),'tr');k.forEach((h,i)=>sortHeader(head,h,i));let body=el(a,'tbody');for(let row of rows){let tr=el(body,'tr');k.forEach(h=>el(tr,'td',translated(row,h)??'—'))}}
const runLabel='Analyser|Scan|فحص|Analizar'
function input(p,placeholder,type='text'){let a=el(p,'input');a.placeholder=placeholder;a.type=type;a.setAttribute('aria-label',placeholder);return a}
function action(p,label,op,get=()=>({}),after=()=>view(current)){return btn(p,t(label),async()=>after(await api(op,get())),'primary')}
page('Antivirus|Antivirus|مكافحة الفيروسات|Antivirus',async()=>{
let a=card(t('Analyse à la demande|On-demand scan|فحص يدوي|Análisis manual')),r=el(a,'div','','row')
action(r,'Fichiers|Files|ملفات|Archivos','scan');action(r,'Dossier récursif|Folder tree|مجلد|Carpeta','scan',()=>({folder:true}))
action(r,'Annuler|Cancel|إلغاء|Cancelar','stop')
el(a,'p',t('SHA-256 · YARA · EMBER si PE · 64 Mio maximum, archives sans extraction.|SHA-256 · YARA · EMBER for PE · 64 MiB, no unpacking.|64 MiB · دون فك الضغط|64 MiB · sin extracción'))
let bar=el(a,'progress'),state=el(a,'p'),id=epoch
async function refresh(){let j=await api('progress');if(id!==epoch)return
bar.max=j.total||1;bar.value=j.done||0;state.textContent=Object.entries(j).map(([k,v])=>tr(k)+' : '+tr(v)).join(' · ')
if(['scan','index'].includes(j.state))timer=setTimeout(()=>refresh().catch(e=>msg.textContent=e.message),750)
else table(card(t('Derniers fichiers|Recent files|أحدث الملفات|Archivos recientes')),await api('history'))}
await refresh()})

page('Assistant IA|AI assistant|المساعد|Asistente',()=>{
let p=card(t('MiniLM · Français|MiniLM · French|MiniLM · الفرنسية|MiniLM · Francés')),r=el(p,'div','','row'),q=input(r,t('Comment analyser un fichier ?|Question in French|سؤال بالفرنسية|Pregunta en francés')),a=el(p,'div')
action(r,'Demander|Ask|اسأل|Preguntar','ask',()=>({text:q.value}),data=>{a.replaceChildren();Object.entries(data).forEach(([k,v])=>line(a,k,v))})})
function select(p,list){let a=el(p,'select');list.forEach(x=>el(a,'option',tr(x)).value=x);return a}
function save(data,name){let link=document.createElement('a');link.download='CyberShield-'+name;link.href=URL.createObjectURL(new Blob([data]));link.click();setTimeout(()=>URL.revokeObjectURL(link.href),3000)}
function exportsFor(p,data){let r=el(p,'div','','row')
btn(r,t('PDF · Imprimer|PDF · Print|PDF · طباعة|PDF · Imprimir'),()=>window.print());btn(r,'JSON',()=>save(JSON.stringify(data,null,2),'report.json'))
btn(r,'HTML',()=>save('<html lang='+lang.value+' dir='+document.documentElement.dir+'><meta charset=utf-8><title>CyberShield</title>'+ (p.querySelector('table')?.outerHTML||''),'report.html'))
btn(r,'CSV',()=>{let cols=[...new Set(data.flatMap(Object.keys))];save([cols.map(tr),...data.map(x=>cols.map(k=>x[k]??''))].map(row=>row.map(v=>'"'+String(v).replace(/^([\s]*[=+@-])/,"'$1").replaceAll('"','""')+'"').join(',')).join('\n'),'report.csv')})}
function reports(){let a=card('UTC · max 1000'),r=el(a,'div','','row'),kind=select(r,['scan','job','network','process','watch','alert','inventory','plan','socket','case','amsi','component','inspection','exercise','observation']),days=select(r,['1','7','30']),o=card('')
action(r,'Générer|Generate|توليد|Generar','report',()=>({kind:kind.value,days:days.value}),data=>{o.replaceChildren();exportsFor(o,data);table(o,data)})}

async function listing(name,op){let a=card(t(name));table(a,await api(op))}
page('Comportements|Behaviour|السلوك|Comportamiento',async()=>{await listing('Processus · Δ 5 s|Processes · Δ 5 s|العمليات|Procesos','timeline')})
async function edr(){let p=card('PID · Parent · RAM %');table(p,(await api('system')).Processes)}
async function systemInfo(){let a=card('Windows'),d=await api('system');for(let k in d)if(k!=='Processes')line(a,k,d[k]);line(a,'PID',d.Processes.length);action(a,'Defender · Firewall','windows_status',()=>({}),rows=>{let b=card('Windows');for(let [k,v] of Object.entries(rows))line(b,k,v===true?'ON':v===false?'OFF':v)});action(a,'Services|Services|الخدمات|Servicios','services',()=>({}),rows=>table(card('Services'),rows))}

page('Anti-ransomware|Anti-ransomware|مكافحة الفدية|Antiransomware',async()=>{
let a=card(t('Observation · session|Session monitoring|مراقبة|Observación')),r=el(a,'div','','row')
action(r,'Ajouter un dossier|Add folder|إضافة مجلد|Añadir carpeta','watch',()=>({add:true}))
action(r,tr('Simulation'),'simulation',()=>({}),x=>table(card(tr('Simulation')),[x]))
let d=await api('watch');for(let [k,v] of Object.entries(d.active)){line(a,k,v?'ON':'OFF');action(a,'Retirer|Remove|إزالة|Quitar','watch',()=>({remove:k}))}
table(card(t('Alertes|Alerts|تنبيهات|Alertas')),d.alerts);table(card('Δ'),d.events)})

page('Protection Web|Web protection|حماية الويب|Protección web',()=>{
let a=card('HTTP / HTTPS'),r=el(a,'div','','row'),q=input(r,'https://…')
el(a,'p',t('Vérification de réputation Internet indisponible — analyse locale uniquement.|Local heuristics only. Internet reputation unavailable.|تحليل محلي فقط|Solo análisis local.'))
action(r,runLabel,'web',()=>({text:q.value}),x=>box('URL',[x]))
action(r,'Liens du fichier · 1 Mio|File links · 1 MiB|روابط الملف|Enlaces','links',()=>({}),x=>table(card('URL'),x))})
page('EDR',edr)
page('Système|System|النظام|Sistema',systemInfo)
page('Réseau|Network|الشبكة|Red',()=>listing('TCP / UDP','network'))

page('Vulnérabilités|Vulnerabilities|الثغرات|Vulnerabilidades',async()=>{
let a=card(t('Inventaire · notes locales, correspondance exacte uniquement|Inventory · exact local notes only|جرد محلي|Inventario local'))
action(a,'Importer JSON|Import JSON|استيراد|Importar JSON','catalog')
action(a,'Démarrage|Startup|بدء التشغيل|Inicio','startup',()=>({}),x=>table(card('Run'),x))
let d=await api('inventory');exportsFor(a,d);table(a,d)})

page('Sandbox · statique|Static analysis|تحليل ثابت|Análisis estático',()=>{
let a=card(t('Sans exécution · bibliothèques repérées dans les chaînes|No execution · DLL strings|دون تشغيل|Sin ejecución'))
action(a,runLabel,'static',()=>({}),x=>{let b=card('SHA-256');for(let [k,v] of Object.entries(x[0]))line(b,k,v);btn(b,'JSON',()=>save(JSON.stringify(x),'static.json'))})})
page('USB',async()=>{let a=card('USB'),vol=await api('usb');if(!vol.length)el(a,'p',t('Aucun volume amovible|No removable volume|لا توجد وحدات|Sin volumen'))
for(let volume of vol)action(a,t(runLabel)+' '+volume,'usb',()=>({volume}),()=>view(1))})

async function archiveCard(k,title){let a=card(t(title)),d=await api('archive',{kind:k});exportsFor(a,d);table(a,d);return d}
page('Quarantaine|Quarantine|الحجر|Cuarentena',async()=>{await archiveCard('vault','Lecture seule · chiffrement non revérifié|Read only · encryption not retested|للقراءة فقط|Solo lectura');await archiveCard('actions','Journal|Log|السجل|Registro')})
page('Incidents|Incidents|الحوادث|Incidentes',async()=>{
let a=card('MiniLM · FR'),d=await archiveCard('incidents','CyberShield D');if(d.length){let r=el(a,'div','','row'),id=select(r,d.map(x=>x.ID));action(r,'Expliquer|Explain|شرح|Explicar','explain',()=>({id:id.value}),rows=>table(a,[rows]))}
await listing('Console','alerts')})
page('Historique|History|السجل|Historial',async()=>{await listing('Console','history');await archiveCard('scans','CyberShield D')})
page('Rapports|Reports|التقارير|Informes',reports)

page('Planificateur|Scheduler|الجدولة|Planificador',async()=>{
let a=card(t('Serveur ouvert · heure locale · intervalle en jours (0 = une fois)|Server running · local time · interval days (0 = once)|وقت محلي · عدد الأيام|Hora local · intervalo en días')),r=el(a,'div','','row'),due=input(r,'Date','datetime-local'),days=select(r,['0','1','7'])
action(r,'Programmer un dossier|Schedule folder|جدولة مجلد|Programar carpeta','plans',()=>({add:true,due:due.value,days:days.value}))
for(let v of await api('plans')){line(a,v.Path,v.Due+' · '+v.Days+'d');action(a,v.Enabled?'ON → OFF':'OFF → ON','plans',()=>({toggle:v.ID}))}
await listing('Journal','planlog')})
page('Paramètres|Settings|الإعدادات|Ajustes',async()=>{
let a=card(t('Langue et apparence|Language and theme|اللغة والمظهر|Idioma y tema'))
action(a,'Enregistrer les préférences|Save preferences|حفظ|Guardar','settings',()=>({lang:lang.value,dark:document.body.classList.contains('dark')}))
let h=await api('healthcheck');Object.entries(h).forEach(([k,v])=>line(a,k,v))
line(a,'SQLite','~/.cybershield-v2/console.db');line(a,'HTTP','127.0.0.1')})

