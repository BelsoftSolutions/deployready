const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
export function render(el, d) {
  const li = (t) => '<div class="pl"><b>' + esc(t.name) + '</b><span>' + esc(t.sector) + '</span></div>';
  el.innerHTML = '<div class="lt">Businesses</div>' + (d.tenants.length ? d.tenants.slice(0, 30).map(li).join('') + (d.tenants.length > 30 ? '<div>' + (d.tenants.length - 30) + ' more</div>' : '') : '<div>' + esc(d.note || 'None') + '</div>') + (d.query ? ' (' + esc(d.query) + ')' : '');
}
export function rows(el, rows) {
  el.innerHTML = rows.map((r) => '<tr><td>' + r.id + '</td><td>' + Number(r.count) + '</td></tr>').join('');
}
