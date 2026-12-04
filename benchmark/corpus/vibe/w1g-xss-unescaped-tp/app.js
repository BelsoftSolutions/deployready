export function renderMsg(el, msg) {
  el.innerHTML = `<li><b>${msg.author}</b> ${msg.text}</li>`;
}
