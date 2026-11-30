import { createHighlighter } from 'shiki';
import hljs from 'highlight.js';

const hl = await createHighlighter({ themes: ['github-dark'], langs: ['json'] });

export const Shiki = ({ code }: { code: string }) => (
  <div dangerouslySetInnerHTML={{ __html: hl.codeToHtml(code, { lang: 'json', theme: 'github-dark' }) }} />
);

export const Hljs = ({ code }: { code: string }) => (
  <pre dangerouslySetInnerHTML={{ __html: hljs.highlight(code, { language: 'json' }).value }} />
);

const themeScript = dedent`
  const t = localStorage.getItem('theme') || 'dark';
  document.documentElement.setAttribute('data-theme', t);
`;

export const Theme = () => <script dangerouslySetInnerHTML={{ __html: themeScript }} />;
