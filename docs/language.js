(() => {
  document.querySelectorAll('[data-current-year]').forEach(node => {
    const year = String(new Date().getFullYear());
    node.textContent = year;
    node.setAttribute('datetime', year);
  });
  const theme = document.querySelector('#theme');
  if (theme) {
    let saved = null;
    try { saved = localStorage.getItem('cybershield-theme'); } catch { /* optional preference */ }
    const paint = light => {
      document.documentElement.classList.toggle('light', light);
      theme.setAttribute('aria-pressed', String(light));
      theme.textContent = light ? '☾' : '◐';
    };
    paint(saved === 'light' || (!saved && matchMedia('(prefers-color-scheme: light)').matches));
    theme.addEventListener('click', () => {
      const next = !document.documentElement.classList.contains('light');
      paint(next);
      try { localStorage.setItem('cybershield-theme', next ? 'light' : 'dark'); } catch { /* optional preference */ }
    });
  }
  const language = document.querySelector('#language');
  language?.addEventListener('change', event => {
    const destination = event.currentTarget.value;
    if (/^(\.\.\/|\.\/)(?:(?:en|es|ar)\/)?(?:[a-z]+\.html)?$/.test(destination)) {
      window.location.assign(destination);
    }
  });
})();
