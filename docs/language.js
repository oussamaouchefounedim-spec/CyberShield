const theme=document.querySelector('#theme')
function paint(light){document.documentElement.classList.toggle('light',light);theme.setAttribute('aria-pressed',String(light));theme.textContent=light?'☾':'☀'}
let saved
try{saved=localStorage.getItem('cybershield-theme')}catch{}
paint(saved?saved==='light':matchMedia('(prefers-color-scheme: light)').matches)
theme.onclick=()=>{const next=!document.documentElement.classList.contains('light');paint(next);try{localStorage.setItem('cybershield-theme',next?'light':'dark')}catch{}}
document.querySelector('select').onchange=e=>{const target=e.target.value;if(/^\.?\.\/(en\/|ar\/|es\/)?(guide\.html)?$/.test(target))location.assign(target+location.hash)}
const filters=document.querySelectorAll('.filter')
filters.forEach((b,index)=>b.onclick=()=>{
 filters.forEach(x=>x.setAttribute('aria-pressed',String(x===b)))
 document.querySelectorAll('.platforms article').forEach((el,i)=>el.hidden=index>0&&i!==index-1)
})
document.querySelectorAll('.copy').forEach(b=>b.onclick=async()=>{
 const code=b.previousElementSibling
 try{await navigator.clipboard.writeText(code.textContent);const initial=b.textContent;b.textContent=b.dataset.done;b.disabled=true;setTimeout(()=>{b.textContent=initial;b.disabled=false},1600)}
 catch{const selection=getSelection();selection.removeAllRanges();selection.selectAllChildren(code)}
})