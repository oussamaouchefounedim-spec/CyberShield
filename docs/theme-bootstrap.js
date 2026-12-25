(() => {
  let saved = null;
  try { saved = localStorage.getItem("cybershield-theme"); } catch { /* optional preference */ }
  const light = saved === "light" || (!saved && matchMedia("(prefers-color-scheme: light)").matches);
  if (light) document.documentElement.classList.add("light");
})();
