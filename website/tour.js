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
