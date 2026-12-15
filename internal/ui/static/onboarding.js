(function () {
  function copyText(id) {
    var el = document.getElementById(id);
    if (!el) return;
    var text = el.value || el.textContent || '';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(function () {});
      return;
    }
    try { el.select(); document.execCommand('copy'); } catch (e) {}
  }

  document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      copyText(btn.getAttribute('data-copy-target'));
      btn.textContent = 'Copiado';
      setTimeout(function () { btn.textContent = 'Copiar'; }, 1500);
    });
  });

  var live = document.querySelector('[data-onboarding-sse="1"]');
  if (!live || !window.EventSource) return;

  function renderDiagnosis(diagnosis) {
    var container = document.getElementById('onboarding-diagnosis');
    if (!container) return;
    container.textContent = '';
    var message = document.createElement('p');
    message.textContent = String(diagnosis.Message || '');
    container.appendChild(message);
    var list = document.createElement('ul');
    [
      ['¿Llegó algún correo a tu dirección?', diagnosis.AnyMailArrived],
      ['¿Falló DKIM?', diagnosis.DKIMFailed],
      ['¿No coincidió la cuenta?', diagnosis.AccountMismatch]
    ].forEach(function (item) {
      var li = document.createElement('li');
      li.textContent = item[0] + ' ' + (item[1] ? 'Sí' : 'No');
      list.appendChild(li);
    });
    container.appendChild(list);
  }

  var es = new EventSource('/onboarding/events');
  es.addEventListener('onboarding', function (ev) {
    var data;
    try { data = JSON.parse(ev.data); } catch (e) { return; }
    var codeEl = document.getElementById('gmail-confirmation-code');
    if (codeEl && data.gmail_found && data.gmail_code) {
      codeEl.textContent = '';
      var strong = document.createElement('strong');
      strong.textContent = String(data.gmail_code);
      codeEl.appendChild(strong);
    }
    if (data.account_verified) {
      es.close();
      window.location.reload();
      return;
    }
    if (data.diagnosis) renderDiagnosis(data.diagnosis);
  });
})();
