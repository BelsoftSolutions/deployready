export async function showDoc(el: HTMLElement, id: string) {
  const res = await fetch(`/api/docs/${id}`);
  const data = await res.json();
  el.innerHTML = data.html;
}
