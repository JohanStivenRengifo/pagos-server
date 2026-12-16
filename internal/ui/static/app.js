(function () {
  // Progressive enhancement: copy buttons stay inert without JS.
  var copyButtons = document.querySelectorAll('[data-copy]');
  for (var i = 0; i < copyButtons.length; i++) { copyButtons[i].hidden = false; }

  function report(button, ok) {
    var status = button.nextElementSibling;
    if (!status || !status.classList.contains('copy-status')) return;
    status.textContent = ok ? 'Copiado' : 'No se pudo copiar. Selecciona el texto y cópialo a mano.';
    clearTimeout(status.copyTimer);
    status.copyTimer = setTimeout(function () { status.textContent = ''; }, 3000);
  }

  function legacyCopy(field) {
    field.focus();
    if (field.select) field.select();
    try { return document.execCommand('copy'); } catch (e) { return false; }
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-copy]');
    if (!button) return;
    var field = document.getElementById(button.getAttribute('data-copy'));
    if (!field) return;
    var text = field.value !== undefined ? field.value : field.textContent;
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        report(button, true);
      }).catch(function () {
        report(button, legacyCopy(field));
      });
    } else {
      report(button, legacyCopy(field));
    }
  });
})();
