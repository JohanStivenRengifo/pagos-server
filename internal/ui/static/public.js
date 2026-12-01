(function () {
  var card = document.querySelector('.card[data-expires-at]');
  var statusEl = document.getElementById('status');
  if (!card || !statusEl) return;
  var expiresAt = new Date(card.getAttribute('data-expires-at'));
  var graceUntil = new Date(card.getAttribute('data-grace-until'));
  var tokenPath = location.pathname;
  function fmtTime(d) {
    try { return d.toLocaleTimeString('es-CO', { hour: 'numeric', minute: '2-digit', hour12: true, timeZone: 'America/Bogota' }); }
    catch (e) { return d.toISOString(); }
  }
  function fmtRemaining(ms) {
    if (ms < 0) ms = 0;
    var s = Math.floor(ms / 1000);
    var h = Math.floor(s / 3600); s %= 3600;
    var m = Math.floor(s / 60); s %= 60;
    if (h > 0) return h + ' h ' + m + ' min';
    if (m > 0) return m + ' min ' + s + ' s';
    return s + ' s';
  }
  function render() {
    var st = card.getAttribute('data-status') || 'waiting';
    if (st === 'paid') { statusEl.textContent = 'Pago confirmado'; return false; }
    if (st === 'expired') { statusEl.textContent = 'Este cobro venció; pide uno nuevo al negocio'; return false; }
    if (st === 'verifying') { statusEl.textContent = 'Si ya transferiste, estamos verificando; no vuelvas a pagar'; return true; }
    var now = new Date();
    var untilExpires = expiresAt - now;
    if (untilExpires > 0) {
      statusEl.innerHTML = 'Transfiere antes de las <time id="expires-message" datetime="' + card.getAttribute('data-expires-at') + '">' + fmtTime(expiresAt) + '</time> (quedan ' + fmtRemaining(untilExpires) + ')';
      return true;
    }
    var untilGrace = graceUntil - now;
    if (untilGrace > 0) {
      card.setAttribute('data-status', 'verifying');
      statusEl.textContent = 'Si ya transferiste, estamos verificando; no vuelvas a pagar';
      return true;
    }
    card.setAttribute('data-status', 'expired');
    statusEl.textContent = 'Este cobro venció; pide uno nuevo al negocio';
    return false;
  }
  var keep = render();
  if (keep) { var t = setInterval(function () { if (!render()) clearInterval(t); }, 1000); }
  if (window.EventSource) {
    var es = new EventSource(tokenPath + '/events');
    es.addEventListener('status', function (ev) {
      try {
        var d = JSON.parse(ev.data);
        card.setAttribute('data-status', d.status || '');
        if (d.status === 'paid' || d.status === 'expired') { es.close(); }
        render();
      } catch (e) {}
    });
  }
})();
