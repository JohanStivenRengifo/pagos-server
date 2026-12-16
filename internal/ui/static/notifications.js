(function () {
  // Progressive enhancement: without EventSource the server-rendered page and
  // counter still work, only the live refresh is missing.
  var root = document.querySelector('[data-notifications-sse]');
  if (!root || typeof window.EventSource !== 'function') return;
  var badge = document.querySelector('[data-unread-count]');
  var fresh = document.querySelector('[data-notifications-new]');
  var lastUnread = badge ? Number(badge.textContent || '0') : 0;
  var source = new EventSource(root.getAttribute('data-notifications-sse'));
  source.addEventListener('notifications', function (event) {
    var payload;
    try { payload = JSON.parse(event.data); } catch (e) { return; }
    if (badge) {
      badge.textContent = String(payload.unread);
      badge.hidden = payload.unread === 0;
    }
    if (fresh && payload.unread > lastUnread) fresh.hidden = false;
    lastUnread = payload.unread;
  });
})();
