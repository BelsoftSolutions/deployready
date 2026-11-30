const esc = (s) => String(s).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');

export function renderRow(el, item) {
  el.innerHTML = `<li><b>${esc(item.name)}</b> ${esc(item.note)}</li>`;
}
