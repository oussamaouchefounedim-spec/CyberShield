'use strict'
const groups=[
 ['Protection|Protection|الحماية|Protección',[0,1,2,4,3,6,19]],
 ['Surveillance|Monitoring|المراقبة|Supervisión',[18,8,11,22,7]],
 ['Analyse|Analysis|التحليل|Análisis',[5,9,10,21]],
 ['Gestion|Management|الإدارة|Gestión',[12,13,14,15]],
 ['Configuration|Settings|الإعدادات|Configuración',[16,17,20]]
]
function navigation(i){
 const n=$('nav');n.replaceChildren()
 let number=0
 for(let [title,indices] of groups){
  el(n,'h3',t(title))
  for(let j of indices){
   const b=btn(n,'',()=>view(j),j===i?'active':'')
   if(i===j)b.setAttribute('aria-current','page')
   el(b,'span',String(++number).padStart(2,'0'));el(b,'div',t(pages[j].label))
  }
 }
 $('#theme').setAttribute('aria-label',t('Changer le thème|Change theme|تغيير المظهر|Cambiar tema'))
 $('#lang').setAttribute('aria-label',t('Langue|Language|اللغة|Idioma'))
}
function sortHeader(row,key,index){
 const th=el(row,'th');th.scope='col'
 let dir=1
 btn(th,tr(key),()=>{
   const body=row.closest('table').querySelector('tbody')
   const rows=[...body.rows].sort((a,b)=>dir*a.cells[index].textContent.localeCompare(b.cells[index].textContent,lang.value,{numeric:true}))
   body.replaceChildren(...rows)
   for(let x of row.children)x.removeAttribute('aria-sort')
   th.setAttribute('aria-sort',dir===1?'ascending':'descending');dir=-dir
 })
}
const globalLabel='Recherche locale · 10 000 événements récents|Search last 10,000 events|البحث في آخر ١٠٠٠٠ حدث|Buscar en 10 000 eventos'
$('#search').addEventListener('keydown',async e=>{
 if(e.key!=='Enter'||e.target.value.trim().length<2)return
 const id=epoch
 try{
  const result=await api('lookup',{term:e.target.value})
  if(id!==epoch)return
  document.querySelector('#localResults')?.remove()
  let b=box(globalLabel,result);b.id='localResults'
  btn(b,t('Fermer|Close|إغلاق|Cerrar'),()=>b.remove())
  root.prepend(b);b.scrollIntoView()
 }catch(err){msg.textContent=err.message}
})
$('#search').title=t(globalLabel)
function extend(i,fn){
 const previous=pages[i].render
 pages[i].render=async()=>{let id=epoch;await previous();if(id===epoch)await fn()}
}
const modes=['quick','full','integrity','usb']
const runConfirm='Confirmer le périmètre ? Les analyses sont limitées et en lecture seule.|Confirm scope? Scans are bounded and read only.|هل تؤكد النطاق؟ الفحص محدود وللقراءة فقط.|¿Confirmar alcance? Análisis limitado y de solo lectura.'
extend(1,()=>{
 let a=card(t('Profils locaux|Local profiles|ملفات الفحص|Perfiles locales')),r=el(a,'div','','row')
 el(a,'p',t('Rapide : Bureau, démarrage et Downloads. Complète : volumes fixes. Les limites de taille, les permissions et le plafond de fichiers restent applicables.|Quick: Desktop, Startup and Downloads. Full: fixed drives. File limits and permissions apply.|سريع: سطح المكتب وبدء التشغيل والتنزيلات. شامل: الأقراص الثابتة ضمن الحدود.|Rápido: escritorio, inicio y descargas. Completo: unidades fijas con límites.'))
 for(let profile of modes.slice(0,2))btn(r,tr(profile),async()=>{
  if(confirm(t(runConfirm))){await api('profile_scan',{profile,confirm:true});await view(1)}
 },'primary')
 action(r,'Importer des SHA-256|Import SHA-256 list|استيراد بصمات|Importar SHA-256','signatures',()=>({}),n=>msg.textContent='SHA-256 · '+n)
 root.prepend(a)
})
function processControls(r,s){
 for(let actionName of ['observe','flag'])action(r,tr(actionName),'mark_process',()=>({ref:s.value,action:actionName}),rows=>box(proctitle,rows).scrollIntoView())
 action(r,'Chronologie|Timeline|التسلسل الزمني|Cronología','related',()=>({ref:s.value}),rows=>timelineBox(rows))
}
function timelineBox(rows){
 const b=card(t('Chronologie|Timeline|التسلسل الزمني|Cronología'))
 b.classList.add('chronicle')
 for(let x of rows.slice(0,25)){
   const a=el(b,'div','','point')
   el(a,'time',x.UTC+' UTC');el(a,'b',tr(x.Kind||x.Event))
   el(a,'span',x.Signal||x.Remote||x.Path||x.Name||x.Ref||'—')
 }
 exportsFor(b,rows);table(b,rows);b.scrollIntoView()
}
pages[6].render=async()=>{
 const id=epoch
 const d=await api('processes')
 if(id!==epoch)return
 let a=card(t('Processus observés|Observed processes|العمليات المرصودة|Procesos observados'),'hero')
 el(a,'h2',d.length+' PID')
 const r=el(a,'div','','row')
 btn(r,t(proctitle),()=>view(18))
 action(r,'Journal Windows · 1 h|Windows log · 1 h|سجل ويندوز · ساعة|Registro Windows · 1 h','event_log',()=>({}),rows=>box('Windows · 4688 / 4689',rows).scrollIntoView())
 const incidents=await api('cases');if(id!==epoch)return
 box('ID',incidents.slice(0,50))
 const log=await api('timeline');if(id!==epoch)return
 box('UTC',log.slice(0,100))
 box('PID · CPU · RAM',d)
}
extend(19,async()=>box('AMSI · UTC',await api('script_history')))
extend(9,()=>{
 let a=card(t('Bulletins locaux|Local advisories|نشرات محلية|Avisos locales'))
 el(a,'p',t('Correspondances exactes de produit, version et éditeur. Vérifiez la source locale.|Exact product, version and publisher. Verify local sources.|تطابق المنتج والإصدار والناشر. تحقق من المصدر.|Coincidencia exacta de producto, versión y editor. Verifique la fuente.'))
 action(a,'Importer JSON|Import JSON|استيراد JSON|Importar JSON','bulletins')
 root.prepend(a)
})
extend(16,async()=>{
 const p=card(t('Tâches avancées|Advanced jobs|مهام متقدمة|Tareas avanzadas')),r=el(p,'div','','row')
 const mode=select(r,modes),due=input(r,'Date','datetime-local'),days=select(r,['0','1','7'])
 const devices=(await api('media')).drives.filter(x=>x.Read)
 const target=select(r,devices.map(x=>x.visit))
 devices.forEach((x,i)=>target.options[i].textContent=x.Volume+' '+(x.Model||'USB'))
 target.hidden=true;mode.onchange=()=>target.hidden=mode.value!=='usb'
 btn(r,t('Planifier|Schedule|جدولة|Programar'),async()=>{
  if(!due.value||mode.value==='usb'&&!target.value){msg.textContent=t('Date ou support manquant|Date or volume missing|التاريخ أو الجهاز مفقود|Falta fecha o unidad');return}
  if(!confirm(tr(mode.value)+' · '+due.value+' · '+t(runConfirm)))return
  await api('jobs',{mode:mode.value,days:Number(days.value),due:due.value,visit:target.value,confirmed:true})
  await view(16)
 },'primary')
 for(let x of await api('jobs')){
  let d=el(p,'div','','row');el(d,'b',tr(x.Mode));el(d,'span',x.Due+' · '+x.Days)
  if(x.Running)el(d,'span',tr('scan'))
  else action(d,x.Enabled?'ON → OFF':'OFF → ON','jobs',()=>({toggle:x.ID}))
 }
 root.prepend(p)
})
extend(17,async()=>{
 let prefs=await api('limits'),p=card(t('Limites et collecte|Resource limits|الحدود والمراقبة|Límites y recopilación')),inputs={}
 for(let k of Object.keys(prefs)){
  let row=el(p,'label',tr(k),'line'),a=input(row,tr(k),k==='network'?'checkbox':'number')
  if(k==='network')a.checked=!!prefs[k];else a.value=prefs[k]
  inputs[k]=a
 }
 el(p,'p',t('Réseau : enregistrer les changements périodiquement. Les adresses restent locales.|Network: periodically log changes locally.|تسجيل تغييرات الشبكة محليًا.|Red: registrar cambios localmente.'))
 action(p,'Enregistrer|Save|حفظ|Guardar','limits',()=>Object.fromEntries(Object.entries(inputs).map(([k,a])=>[k,k==='network'?Number(a.checked):Number(a.value)])),()=>msg.textContent=t('Enregistré|Saved|تم الحفظ|Guardado'))
})
extend(12,async()=>box('UTC · SHA-256',await api('report',{kind:'exercise',days:30})))
extend(13,async()=>{let b=box('ID',await api('cases'));btn(b,t(pages[21].label),()=>view(21));root.prepend(b)})

