export function showMessage(el) {
  el.innerHTML = '<p>' + decodeURIComponent(location.hash.slice(1)) + '</p>';
}
