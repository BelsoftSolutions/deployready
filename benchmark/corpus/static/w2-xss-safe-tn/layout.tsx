const THEME_COLOR_SCRIPT = `document.documentElement.classList.add('dark');`;
export function Layout({ children, jsonLd }) {
  return (
    <html>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_COLOR_SCRIPT }} />
        <style dangerouslySetInnerHTML={{ __html: 'body { margin: 0 }' }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
export function render(el, html) {
  el.innerHTML = DOMPurify.sanitize(html);
  el.outerHTML = '';
}
