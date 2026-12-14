// Runs before first paint so the chosen theme never flashes. Classic script on purpose.
(function () {
  var theme = 'dark';
  try {
    var saved = localStorage.getItem('linkora-theme');
    if (saved === 'light' || saved === 'dark') theme = saved;
    else if (window.matchMedia('(prefers-color-scheme: light)').matches) theme = 'light';
  } catch (e) { /* storage blocked: keep dark */ }
  document.documentElement.dataset.theme = theme;
})();
