function cleanText(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function draw(items) {
  document.getElementById('list').innerHTML = items.map(function (i) { return '<li>' + cleanText(i.name) + '</li>'; }).join('');
}
fetch('/api/items').then(function (r) { return r.json(); }).then(draw);
window.addEventListener('error', function (error) {
  document.getElementById('root').innerHTML = '<pre>' + error.message + '</pre>';
});
