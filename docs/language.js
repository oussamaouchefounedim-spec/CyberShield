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
  const gallery = document.querySelector('#gallery-lightbox');
  const galleryButtons = [...document.querySelectorAll('[data-gallery-index]')];
  const galleryImage = document.querySelector('#lightbox-image');
  const galleryCaption = document.querySelector('#lightbox-caption');
  if (gallery && galleryButtons.length && galleryImage && galleryCaption) {
    let activeGalleryIndex = 0;
    let galleryOpener = null;
    const showGalleryItem = index => {
      activeGalleryIndex = (index + galleryButtons.length) % galleryButtons.length;
      const source = galleryButtons[activeGalleryIndex];
      galleryImage.src = source.dataset.gallerySrc;
      galleryImage.alt = source.dataset.galleryAlt || '';
      galleryCaption.textContent = [source.dataset.galleryCaption, source.dataset.galleryDescription]
        .filter(Boolean)
        .join(' · ');
    };
    galleryButtons.forEach(button => button.addEventListener('click', () => {
      galleryOpener = button;
      showGalleryItem(Number(button.dataset.galleryIndex));
      gallery.showModal();
    }));
    gallery.querySelector('[data-lightbox-close]')?.addEventListener('click', () => gallery.close());
    gallery.querySelector('[data-lightbox-prev]')?.addEventListener('click', () => showGalleryItem(activeGalleryIndex - 1));
    gallery.querySelector('[data-lightbox-next]')?.addEventListener('click', () => showGalleryItem(activeGalleryIndex + 1));
    gallery.addEventListener('keydown', event => {
      if (event.key === 'ArrowLeft') {
        event.preventDefault();
        showGalleryItem(activeGalleryIndex - 1);
      } else if (event.key === 'ArrowRight') {
        event.preventDefault();
        showGalleryItem(activeGalleryIndex + 1);
      } else if (event.key === 'Escape' && gallery.open) {
        event.preventDefault();
        gallery.close();
      }
    });
    gallery.addEventListener('close', () => galleryOpener?.focus());
  }
})();
