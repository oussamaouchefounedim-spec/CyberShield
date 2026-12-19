const choices = document.querySelectorAll('.choice')
const screenLink = document.querySelector('.screen')
choices.forEach(button => button.onclick = () => {
  choices.forEach(b => b.setAttribute('aria-pressed', b === button))
  screenLink.href = screenLink.firstElementChild.src = button.dataset.src
  screenLink.firstElementChild.alt = button.childNodes[1].textContent
})
const filters = document.querySelectorAll('[data-filter]')
const boxes = document.querySelectorAll('.box')
function filter(index) {
  filters.forEach((b,i) => b.setAttribute('aria-pressed', i === index))
  boxes.forEach((box,i) => box.hidden = index !== 0 && [1,2,1,3][i] !== index)
  document.querySelector('.guide').hidden = index !== 0 && index !== 2
}
filters.forEach((b,i) => b.onclick = () => filter(i))
document.querySelector('.secondary').onclick = () => filter(2)
document.querySelector('nav a[href="#install"]').onclick = () => filter(0)
if(location.hash === '#linux') filter(2)
document.querySelectorAll('[data-done]').forEach(button => {
  const label = button.textContent
  button.onclick = async () => {
    const code = button.previousElementSibling
    try {
      await navigator.clipboard.writeText(code.textContent)
      button.textContent = button.dataset.done
      setTimeout(() => button.textContent = label, 1600)
    } catch {
      const range = document.createRange()
      range.selectNodeContents(code)
      getSelection().removeAllRanges()
      getSelection().addRange(range)
    }
  }
})

const one = selector => document.querySelector(selector)
const menu = one('.menu'), product = one('.product')
function closeMenus() {
  menu.setAttribute('aria-expanded', 'false')
  product.open = false
}
menu.onclick = () => {
  const opening = menu.getAttribute('aria-expanded') === 'false'
  closeMenus()
  if (opening) menu.setAttribute('aria-expanded', 'true')
}
document.addEventListener('click', event => {
  if (!event.target.closest('header') || event.target.closest('a')) closeMenus()
  else if (!product.contains(event.target)) product.open = false
})
document.addEventListener('keydown', event => {
  if(event.key === 'Escape') {
    if(menu.getAttribute('aria-expanded') === 'true') menu.focus()
    else if(product.open) product.querySelector('summary').focus()
    closeMenus()
  }
})
one('.top').onclick = () => filter(0)
const destinations = [...document.querySelectorAll('nav a[href^="#"]')]
const sections = destinations.map(link => one(link.hash))
function updateNavigation() {
  const active = sections.filter(section => section.getBoundingClientRect().top <= 130).pop()
  destinations.forEach((link,i) => {
    link.classList.toggle('active', sections[i] === active)
    if (sections[i] === active) link.setAttribute('aria-current','location')
    else link.removeAttribute('aria-current')
  })
}
window.addEventListener('scroll',updateNavigation,{passive:true})
updateNavigation()
const lang = one('select')
const compact = matchMedia('(max-width:640px)')
const full = Array.from(lang.options, opt => opt.text)
function abbreviate() {
  Array.from(lang.options).forEach((opt,i) => opt.text = compact.matches && opt.selected ? ['FR','EN','ES','AR'][i] : full[i])
}
compact.onchange = abbreviate
abbreviate()
const dialog = one('dialog')
document.querySelectorAll('.preview,.screen').forEach(a => a.onclick = e => {
  e.preventDefault()
  const img = dialog.querySelector('img')
  img.src = a.href
  img.alt = a.querySelector('img').alt
  dialog.showModal()
})
dialog.onclick = e => { if(e.target.tagName !== 'IMG') dialog.close() }
const search = one('input[type=search]')
const normalize = text => text.normalize('NFD').replace(/\p{M}/gu,'').toLowerCase()
search.oninput = () => {
  const query = normalize(search.value.trim())
  document.querySelectorAll('#faq details').forEach(d => {
    d.hidden = !normalize(d.textContent).includes(query)
    d.open = !!query && !d.hidden
  })
  one('.empty').hidden = !!one('#faq details:not([hidden])')
}
const hashes = {
  "9c9548a3c6b32273c93d1cd34c5809e6b83d98f8484550da01930eed41dbd957": "CyberShield-Extension-2.2.1.zip",
  "79a886f5d557c1e844fcaa6acb8508291f6cfe927ec782490e50cb5335d0743d": "CyberShield-Extension-2.2.0.zip",
  "1c80fb9f04ada06b9eed02c0fa6dd793576b2cfc798fc99210165b2b46f714cc": "CyberShield-Extension-2.1.1.zip",
  "e7970f902dcf42e7a38d9e1fd2d759c68062db84be9d456fcbf4444412a591d1": "CyberShield-Linux-amd64.deb",
  "ad072cfccd5f8a06df6917d1829d312e01235e9aba05a528e0a734e7c13103fe": "CyberShield-Setup-x64.msi",
  "3e94e6110e5e14f2517e9481fda729a4d218adee614d1a3c2c762a594c49c61b": "CyberShield-Windows-x64.zip",
  "f01330ebec31e77c44e0ef6bfe91ba2344b555da2e0a6055a92fafff56094a7a": "CyberShield-Extension.zip"
}
const file = one('#file'), pick = one('#pick'), output = one('output')
pick.onclick = () => file.click()
file.onchange = async () => {
  const f = file.files[0]
  if (!f) return
  pick.disabled = true
  output.className = 'bad'
  try {
    if (f.size > 200000000) {
      output.textContent = one('.upload small').textContent
      return
    }
    output.textContent = output.dataset.wait
    const bytes = await crypto.subtle.digest('SHA-256', await f.arrayBuffer())
    const digest = Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2,'0')).join('')
    const name = hashes[digest]
    if (name) output.className = ''
    output.textContent = name ? output.dataset.good + ' · ' + name : output.dataset.bad
  } catch {
    output.textContent = output.dataset.error
  } finally {
    pick.disabled = false
    file.value = ''
  }
}
