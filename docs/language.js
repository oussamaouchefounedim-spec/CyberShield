const theme=document.querySelector('button')
function paint(light){document.documentElement.classList.toggle('light',light);theme.setAttribute('aria-pressed',String(light));theme.textContent=light?'☾':'☀'}
paint(matchMedia('(prefers-color-scheme: light)').matches)
theme.onclick=()=>paint(!document.documentElement.classList.contains('light'))
document.querySelector('select').onchange=e=>{const target=e.target.value;if(/^\.\.?\/(en\/|ar\/|es\/)?$/.test(target))location.assign(target+location.hash)}