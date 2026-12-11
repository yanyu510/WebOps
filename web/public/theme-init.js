(function () {
  try {
    var t = localStorage.getItem('webops_theme');
    if (t === 'light' || t === 'dark') {
      var r = document.documentElement;
      r.setAttribute('data-theme', t);
      r.classList.toggle('dark', t === 'dark');
      r.classList.toggle('light', t === 'light');
      r.style.colorScheme = t;
    }
  } catch (e) {}
})();
