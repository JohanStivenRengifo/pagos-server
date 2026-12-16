(function () {
  // Live cobros list: the server renders the table, this only refreshes it when
  // an SSE event says something changed, so there is one rendering source.
  var live = document.getElementById('intents-live');
  if (!live || !window.EventSource) return;
  var params = new URLSearchParams();
  var state = live.getAttribute('data-estado');
  if (state) params.set('estado', state);
  var query = params.toString();
  var source = new EventSource('/intents/events' + (query ? '?' + query : ''));
  source.addEventListener('intents', function () {
    fetch(location.pathname + location.search, { headers: { Accept: 'text/html' }, credentials: 'same-origin' })
      .then(function (response) { return response.text(); })
      .then(function (html) {
        var fresh = new DOMParser().parseFromString(html, 'text/html').getElementById('intents-table');
        var current = document.getElementById('intents-table');
        if (fresh && current) current.replaceWith(fresh);
      })
      .catch(function () {});
  });
})();
