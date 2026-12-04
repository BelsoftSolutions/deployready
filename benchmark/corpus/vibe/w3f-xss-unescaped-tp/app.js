fetch('/api/items').then(function (r) { return r.json(); }).then(function (d) {
  document.getElementById('list').innerHTML = '<li>' + d.name + '</li>';
});
