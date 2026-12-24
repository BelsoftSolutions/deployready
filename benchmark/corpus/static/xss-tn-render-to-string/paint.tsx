import { renderToString } from "react-dom/server";
export function paint(el, text, raw) {
  el.innerHTML = renderToString(<p>{text}</p>);
}
