'use strict'
const usbWords={
good:'Bon · contrôles Windows|Good · Windows checks|جيد · فحوصات ويندوز|Bien · controles Windows',
warn:'Attention|Warning|تنبيه|Atención',bad:'Problème|Problem|مشكلة|Problema',unknown:'Inconnu|Unknown|غير معروف|Desconocido',
attached:'Périphérique connecté|Device connected|تم التوصيل|Dispositivo conectado',removed:'Périphérique déconnecté|Device disconnected|تم فصل الجهاز|Dispositivo desconectado',
auto:'Analyse automatique démarrée|Automatic scan started|بدأ الفحص التلقائي|Análisis automático iniciado',
done:'Analyse terminée|Scan complete|اكتمل الفحص|Análisis terminado',
cancelled:'Analyse interrompue|Scan interrupted|توقف الفحص|Análisis interrumpido',
disconnected:'Analyse interrompue · déconnexion|Interrupted · disconnected|توقف الفحص · تم الفصل|Interrumpido · desconexión',
index:'Inventaire en cours|Indexing|جارٍ العد|Enumerando',scan:'Analyse en cours|Scanning|جارٍ الفحص|Analizando',
incomplete:'Analyse partielle|Partial scan|فحص جزئي|Análisis parcial',error:'Erreur d’accès|Access error|خطأ وصول|Error de acceso',
readError:'Erreur de lecture|Read error|خطأ قراءة|Error de lectura',suspect:'Fichier suspect|Suspicious file|ملف مشبوه|Archivo sospechoso',
Spacewarn:'Espace libre faible|Low disk space|مساحة محدودة|Poco espacio',
Spacelow:'Volume presque plein|Volume almost full|الوحدة ممتلئة تقريبا|Volumen casi lleno',
Levelwarn:'Avertissement de stockage|Storage warning|تحذير التخزين|Aviso de almacenamiento',
Levelbad:'Volume inaccessible ou en erreur|Volume inaccessible or unhealthy|خطأ في الوحدة|Volumen inaccesible o con error',
none:'Analyse non démarrée|No scan yet|لم يبدأ الفحص|Sin análisis',
storage:'Utilisation du stockage|Storage usage|استخدام التخزين|Uso del almacenamiento',
health:'État de santé du périphérique|Device health|حالة الجهاز|Estado del dispositivo',
security:'Sécurité du périphérique|Device security|أمان الجهاز|Seguridad del dispositivo',
identity:'Identité|Identity|الهوية|Identidad',hardware:'Santé matérielle|Hardware health|صحة العتاد|Estado físico',
history:'Historique USB|USB history|سجل USB|Historial USB',
limit:"Les contrôles réalisés ne garantissent pas l'absence absolue de malware ni l'absence de défaut matériel non détectable.|Checks cannot guarantee the absence of malware or hidden hardware defects.|لا تضمن الفحوصات خلو الجهاز من البرمجيات الضارة أو العيوب الخفية.|Las comprobaciones no garantizan la ausencia de malware ni de defectos físicos ocultos.",
unavailable:'Santé matérielle non disponible pour ce périphérique. Les contrôles Windows du volume ne permettent pas de certifier son état physique.|Hardware health unavailable. Windows volume checks cannot certify physical health.|صحة العتاد غير متاحة. لا تثبت فحوصات ويندوز سلامة العتاد.|Salud física no disponible. Windows no certifica el estado físico.',
files:'Fichiers|Files|ملفات|Archivos',time:'Durée|Duration|المدة|Duración',
arrival:'Connexion observée|First observed|رصد الاتصال|Conexión observada',left:'Déconnexion observée|Disconnect observed|رصد الفصل|Desconexión observada',
count:'Analysés / total|Scanned / total|المفحوص / الإجمالي|Analizados / total',
legacy:'Ancienne analyse liée au numéro de volume uniquement|Older scan linked only by volume number|فحص سابق مرتبط برقم الوحدة فقط|Análisis previo por número de volumen',
empty:'Aucun support détecté|No media detected|لا يوجد جهاز|Sin dispositivo',
busy:'Mesures indisponibles|Measurements unavailable|القياسات غير متاحة|Datos no disponibles',
}
const u=k=>t(usbWords[k]||'—'),size=n=>n==null?'—':driveSize(n)
const usbDate=x=>x?new Date(x.includes('T')?x:x.replace(' ','T')+'Z').toLocaleString(lang.value):'—'
function fields(d){
 let j=d.Current||d.Scan,pct=d.Total?(100*d.Used/d.Total).toLocaleString(lang.value,{maximumFractionDigits:2})+' %':'—'
 return [
 ['identity',[
 ['Volume',d.Volume],['Label',d.Label],['Model',d.Model],[t('Fabricant|Manufacturer|المصنع|Fabricante'),d.Manufacturer],
 [t('Type|Type|نوع|Tipo'),[d.USB?'USB':null,d.Medium].filter(Boolean).join(' ')||'—'],['USB-C',u('unknown')],
 [t('N° matériel|Hardware serial|رقم الجهاز|Serie del equipo'),d.HardwareSerial],['Windows ID',d.WindowsID||d.Identifier],['Serial',d.Serial],
 [t('Partitions|Partitions|أقسام|Particiones'),d.Partitions],[t('Capacité disque|Disk capacity|سعة القرص|Capacidad del disco'),size(d.Capacity)]]],
 ['storage',[[t('Capacité du volume|Volume size|سعة الوحدة|Capacidad del volumen'),size(d.Total)],[t('Utilisé|Used|المستخدم|Usado'),size(d.Used)],[t('Libre|Free|متاح|Libre'),size(d.Free)],[u('storage'),pct]]],
 ['health',[[u('health'),u(d.Level)],['Windows · '+tr('Volume'),driveHealth(d.Health)],['Windows · '+tr('Status'),driveHealth(d.DiskHealth)],
 ['Format',d.Format],[t('Monté|Mounted|مثبت|Montado'),d.Mounted],[t('Lecture du dossier racine|Root listing|قراءة المجلد|Lectura del directorio'),d.Mounted?d.Read:null],
 [t('Lecture seule|Read-only|للقراءة فقط|Solo lectura'),d.ReadOnly],
 [t('Écriture|Write|كتابة|Escritura'),d.ReadOnly?t('Protégée|Protected|محمي|Protegido'):t('Non testée|Not tested|غير مختبرة|Sin probar')],
 [t('Indicateur Windows de vérification|Windows dirty flag|علامة الفحص|Marca de comprobación'),d.Dirty]]],
 ['hardware',[[t('Alerte SMART|SMART warning|تنبيه SMART|Alerta SMART'),d.Predict],['°C',d.Temperature],
 [t('Heures de fonctionnement|Power-on hours|ساعات التشغيل|Horas de uso'),d.PowerOnHours],
 [t('Erreurs de lecture non corrigées|Uncorrected reads|أخطاء قراءة|Errores de lectura'),d.ReadErrorsUncorrected],
 [t('Erreurs d’écriture non corrigées|Uncorrected writes|أخطاء كتابة|Errores de escritura'),d.WriteErrorsUncorrected],
 [t('Secteurs réalloués|Reallocated sectors|قطاعات معاد تخصيصها|Sectores reasignados'),null]]],
 ['security',[[tr('Status'),u(j?.state||'none')],[u('count'),j?(j.errors==null&&j.skipped?'—':j.done-(j.errors||0))+' / '+(j.limit||j.state==='index'?'—':j.total):null],
 [t('Ignorés|Skipped|متجاهل|Omitidos'),j?.errors??(j?.skipped===0?0:null)],[tr('Incomplets'),j?.partial],[t('Suspects ≥ 40|Suspicious ≥ 40|مشبوه ≥ 40|Sospechosos ≥ 40'),j?.alerts],
 [t('Menaces confirmées|Confirmed threats|تهديدات مؤكدة|Amenazas confirmadas'),null],
 [t('Isolés par cette analyse|Isolated by this scan|عزل بهذا الفحص|Aislados por el análisis'),j?0:null],[u('time'),j?.elapsed==null?null:j.elapsed+' s']]],
 ['history',[[u('arrival'),usbDate(d.arrival)],[t('Dernière analyse|Last scan|آخر فحص|Último análisis'),usbDate(d.Scan?.UTC)],[tr('Status'),u(d.Scan?.state||'none')]]]]
}
function drawDrive(parent,d,compact){
 let a=el(parent,'div','','drive '+d.Level),r=el(a,'div','','row')
 el(r,'h2',d.Volume+' · '+(d.Label||d.Model||'USB'))
 el(r,'span',u(d.Level),'chip')
 let grid=el(a,'div','','drivegrid')
 for(let [key,items] of fields(d)){
  if(compact&&!['storage','security'].includes(key))continue
  let b=el(grid,'div','','unit')
  el(b,'h3',u(key))
  if(key==='storage'&&d.Total){let meter=el(b,'progress');meter.max=d.Total;meter.value=d.Used;meter.setAttribute('aria-label',u(key))}
  for(let [k,v] of items)line(b,k,v===null||v===undefined||v===''?'—':v)
  if(key==='storage'&&d.Space)el(b,'p',u('Space'+d.Space),'warning')
  if(key==='hardware'&&items.every(x=>x[1]==null))el(b,'p',u('unavailable'))
  if(key==='security'&&d.Current?.total){let bar=el(b,'progress');bar.max=d.Current.total;bar.value=d.Current.done}
  if(key==='security'&&d.Scan?.legacy)el(b,'p',u('legacy'))
  if(key==='health'&&d.ReadOnly)el(b,'p',t('Écriture protégée|Write protected|محمي من الكتابة|Protegido contra escritura'),'warning')
 }
 let controls=el(a,'div','','row')
 if(compact)btn(controls,t('Détails USB|USB details|تفاصيل USB|Detalles USB'),()=>view(11))
 else{
 if(d.Current)action(controls,'Annuler|Cancel|إلغاء|Cancelar','stop',()=>({}),()=>{})
 else if(d.Read)action(controls,t(runLabel)+' '+d.Volume,'scan_volume',()=>({visit:d.visit}),()=>{msg.textContent=u('scan')})
 btn(controls,u('files')+' · '+t('Rapport|Report|تقرير|Informe'),()=>fileReport(d))
 }
}
let seenUSB=new Set()
function present(list,compact,outer,version){
 let json=JSON.stringify(list)
 if(version!==json){
 outer.replaceChildren()
 if(!list.length)el(outer,'p',u('empty'))
 list.forEach(d=>drawDrive(outer,d,compact))
 }
 return json
}
async function follow(panel,compact){
 const id=epoch
 let version=''
 async function update(){
  if(id!==epoch)return
  try{
   let data=await api('media')
   if(id!==epoch)return
   version=present(data.drives,compact,panel,version)
  }catch{panel.replaceChildren();el(panel,'p',u('busy'));version=''}
  if(id===epoch)timer=setTimeout(update,2500)
 }
 await update()
}
async function usbOverview(a){await follow(el(a,'div'),true)}
async function usbView(){
 let a=card('USB'),top=el(a,'div','','row')
 btn(top,u('history'),()=>view(pages.length-1))
 let prefs=await api('preferences')
 let options=el(a,'details')
 el(options,'summary',t('Analyse automatique et seuils|Auto scan and thresholds|الفحص التلقائي والحدود|Análisis automático y límites'))
 let r=el(options,'div','','row')
 function setting(label,key,type){let l=el(r,'label',t(label)),i=input(l,'',type);if(type==='checkbox')i.checked=prefs[key];else{i.min=1;i.max=95;i.value=prefs[key]}return i}
 let auto=setting('Analyser les nouvelles clés USB amovibles|Scan new removable USB drives|فحص وحدات USB الجديدة|Analizar nuevas memorias USB','auto','checkbox'),
 warn=setting('Alerte sous %|Warn below %|تنبيه دون %|Avisar bajo %','warn','number'),low=setting('Critique sous %|Low below %|حرج دون %|Crítico bajo %','low','number')
 action(r,'Enregistrer|Save|حفظ|Guardar','preferences',()=>({auto:auto.checked,warn:Number(warn.value),low:Number(low.value)}),()=>msg.textContent=t('Enregistré|Saved|تم الحفظ|Guardado'))
 el(a,'p',u('limit'))
 await follow(el(a,'div'),false)
}
page('Historique USB|USB history|سجل USB|Historial USB',async()=>{
 let list=await api('visits'),a=card(u('history'))
 if(!list.length)el(a,'p',t('Aucun historique|No history|لا سجل|Sin historial'))
 for(let x of list){
  let b=el(a,'details');el(b,'summary',x.Volume+' · '+(x.Model||'USB')+' · '+usbDate(x.arrival))
  line(b,u('arrival'),usbDate(x.arrival));line(b,u('left'),usbDate(x.departure));line(b,'Format',x.Format);line(b,u('storage'),size(x.Total));line(b,u('health'),u(x.Level))
  line(b,u('security'),u(x.Scan?.state||'none'));line(b,'UTC',x.Scan?.UTC);line(b,u('time'),x.Scan?.elapsed)
  if(x.Scan?.Run)btn(b,u('files'),()=>fileReport(x))
  btn(b,t('Oublier cette connexion|Forget this visit|نسيان الاتصال|Olvidar conexión'),async()=>{
  if(confirm(t('Effacer cette fiche de connexion ? Les analyses sont conservées.|Remove this connection record? Scans stay saved.|حذف سجل الاتصال فقط؟|¿Borrar la conexión y conservar los análisis?'))){
    await api('forget',{id:x.id,confirm:x.id});await view(current)
  }})
 }
})

async function fileReport(d){
 const id=epoch,j=d.Current||d.Scan
 const rows=j?.Run?await api('details',{run:j.Run}):j?.legacy?await api('details',{legacy:true,serial:d.Serial}):[]
 if(id!==epoch)return
 document.querySelector('#usbReport')?.remove()
 let b=card(u('files'));b.id='usbReport'
 let title='CyberShield USB · '+d.Volume
 let summary=fields(d).flatMap(([k,pairs])=>pairs.map(([label,value])=>[u(k),tr(label),tr(value)??'—']))
 let disclaimer=u('limit')+(j?.legacy?' '+u('legacy'):'')
 let cols=['File','Type','Bytes','SHA256','Result','Score','Details','Engine','Verdict','Advice','Signature']
 let r=el(b,'div','','row')
 btn(r,'JSON',()=>save(JSON.stringify({title,summary,rows,disclaimer},null,2),'USB.json'))
 function html(){
  let node=document.createElement('main');el(node,'h1',title)
  el(node,'p',disclaimer)
  let a=el(node,'table')
  for(let fields of summary){let row=el(a,'tr');fields.forEach(x=>el(row,'td',x))}
  table(node,rows)
  return '<!doctype html><html lang="'+lang.value+'" dir="'+document.documentElement.dir+'"><meta charset=utf-8><title>CyberShield USB</title><style>@page{size:A4 landscape;margin:10mm}body{font:12px system-ui}table{width:100%;border-collapse:collapse;table-layout:fixed;margin:18px 0}td,th{border:1px solid #ccc;padding:5px;overflow-wrap:anywhere}tr{break-inside:avoid}</style>'+node.outerHTML+'</html>'
 }
 btn(r,'HTML',()=>save(html(),'USB.html'))
 btn(r,'CSV',()=>{
 let data=[[title],...summary,[disclaimer],cols.map(tr),...rows.map(row=>cols.map(k=>translated(row,k)??''))]
 save('\ufeff'+data.map(row=>row.map(v=>'"'+String(v).replace(/^[\s\uFEFF]*[=+@-]/,m=>"'"+m).replaceAll('"','""')+'"').join(',')).join('\r\n'),'USB.csv')})
 btn(r,t('Imprimer / PDF|Print / PDF|طباعة / PDF|Imprimir / PDF'),()=>{
  let printArea=document.createElement('div')
  printArea.id='usbPrint';el(printArea,'h1',title);el(printArea,'p',disclaimer)
  let a=el(printArea,'table')
  for(let fields of summary){let row=el(a,'tr');fields.forEach(x=>el(row,'td',x))}
  table(printArea,rows);document.body.append(printArea)
  try{window.print()}finally{printArea.remove()}
 })
 el(b,'p',disclaimer)
 let counts=new Map()
 for(let row of rows){let ext=row.Type?.toLowerCase()||'—';counts.set(ext,(counts.get(ext)||0)+1)}
 let form=el(b,'div','','row'),q=input(form,t('Nom ou SHA-256|Name or SHA-256|اسم أو بصمة|Nombre o SHA-256'),'search')
 const all=t('Tous|All|الكل|Todos')
 let ext=select(form,[all,...counts.keys()]),filter=select(form,[all,'complete','partial','incomplete','≥ 40']),sort=select(form,cols)
 for(let option of Array.from(ext.options).slice(1))option.textContent=option.value+' ('+counts.get(option.value)+')'
 let grouped=false
 btn(form,t('Grouper par extension|Group by extension|تجميع حسب الامتداد|Agrupar por extensión'),()=>{grouped=!grouped;offset=0;update()})
 let asc=1,dir=btn(form,'↑',()=>{asc=-asc;dir.textContent=asc===1?'↑':'↓';update()})
 let area=el(b,'div'),offset=0
 function update(){
 let query=q.value.trim().toLowerCase(),k=sort.value
 let list=rows.filter(x=>(ext.value===all||(x.Type?.toLowerCase()||'—')===ext.value)&&(filter.value===all||(filter.value==='≥ 40'?x.Score>=40:x.Result===filter.value))&&[x.File,x.SHA256].some(v=>String(v||'').toLowerCase().includes(query)))
 list.sort((a,b)=>asc*String(a[k]??'').localeCompare(String(b[k]??''),lang.value,{numeric:true}))
 area.replaceChildren()
 let pages=el(area,'div','','row')
 line(pages,u('files'),list.length+' / '+rows.length)
 if(offset)btn(pages,'←',()=>{offset-=100;update()})
 if(offset+100<list.length)btn(pages,'→',()=>{offset+=100;update()})
 if(grouped&&list.length){
   const groups=new Map()
   for(let x of list){let e=x.Type?.toLowerCase()||'—';if(!groups.has(e))groups.set(e,[]);groups.get(e).push(x)}
   for(let [name,files] of groups){
     let g=el(area,'details');el(g,'summary',name+' · '+files.length)
     g.ontoggle=()=>{if(g.open&&!g.querySelector('table'))table(g,files)}
   }
   pages.replaceChildren();line(pages,u('files'),list.length)
 }else table(area,list.slice(offset,offset+100))
 }
 form.oninput=()=>{offset=0;update()};update();b.scrollIntoView()
}
const usbNotices=el(document.body,'div','','usbNotices')
usbNotices.setAttribute('role','status')
async function receiveUSB(){
 if(session&&!document.hidden){
  try{
   let data=await api('media')
   let fresh=data.messages.filter(e=>!seenUSB.has(e.id))
   seenUSB=new Set(data.messages.map(e=>e.id))
   if(fresh.length){
    usbNotices.replaceChildren()
    for(let event of fresh.slice(-4)){
      let notice=btn(usbNotices,event.drive+' · '+u(event.tag),()=>{notice.remove();return view(11)})
      setTimeout(()=>notice.remove(),7500)
    }
   }
  }catch{}
 }
 setTimeout(receiveUSB,4500)
}
setTimeout(receiveUSB,2000)

