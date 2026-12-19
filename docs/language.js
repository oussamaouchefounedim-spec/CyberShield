if (window.top !== window.self) {
  document.documentElement.replaceChildren()
} else {
  const root = document.documentElement.lang === 'fr' ? './' : '../'
  const pages = ['', 'en/', 'es/', 'ar/'].map(path => root + path)
  document.querySelector('select').addEventListener('change', event => {
    if (pages.includes(event.target.value)) location.assign(event.target.value)
  })
}
