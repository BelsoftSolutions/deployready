const Directory = {
  _escapeHTML(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; },
  show(el, rows) {
    el.innerHTML = rows.map((v) => {
      const lat = v.place.lat;
      const link = lat ? '<a href="https://maps.example/?q=' + lat + ',' + v.place.lon + '">map</a>' : '';
      return '<li onclick="Open(\'' + v.item_id + '\')">' + this._escapeHTML(v.name) + link + '</li>';
    }).join('');
  },
};
