import { renderToString } from "react-dom/server";
export function paint(el, url) {
  el.innerHTML = renderToString(<a href={url}>profile</a>);
}
