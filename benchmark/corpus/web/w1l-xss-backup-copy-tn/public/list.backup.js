const Directory = {
  show(el, rows) {
    el.innerHTML = rows.map((v) => '<li>' + v.name + '</li>').join('');
  },
};
