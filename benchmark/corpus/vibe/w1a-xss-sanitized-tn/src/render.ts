import DOMPurify from 'dompurify';
import he from 'he';

function badgeSvg(theme: string) {
  return `<svg class="${theme}"></svg>`;
}

export function render(el: HTMLElement, userHtml: string, name: string) {
  el.innerHTML = DOMPurify.sanitize(userHtml, { USE_PROFILES: { html: true } });
  const title = document.getElementById('title');
  if (title) title.innerHTML = '<b>' + he.encode(name) + '</b>';
  const badge = document.getElementById('badge');
  if (badge) badge.innerHTML = badgeSvg('dark');
}
