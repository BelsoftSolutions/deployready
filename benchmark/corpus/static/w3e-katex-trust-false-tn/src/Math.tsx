import katex from 'katex';
export function Math({ tex }: { tex: string }) {
  const html = katex.renderToString(tex, { throwOnError: false, trust: false });
  return <span dangerouslySetInnerHTML={{ __html: html }} />;
}
