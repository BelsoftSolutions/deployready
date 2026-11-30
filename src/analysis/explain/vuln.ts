/** Plain-English templates for the 0.8 recall rules (path traversal, Supabase filter injection). */
import type { RuleTemplate } from './types';

export const VULN_RULES: Record<string, RuleTemplate> = {
  'path-traversal': {
    what: 'A file name from the request is used to read or write files, so an attacker can walk out of the intended folder with ../ and read your .env or overwrite server files.',
    fix: {
      generic: [
        'Reduce the name to its last segment, join it to a fixed folder, and check the result stays inside that folder:',
        '```ts',
        'const base = path.resolve(process.cwd(), \'uploads\');',
        'const target = path.resolve(base, path.basename(name));',
        'if (!target.startsWith(base + path.sep)) throw new Error(\'bad path\');',
        '```',
      ].join('\n'),
      python: [
        'Use werkzeug\'s secure_filename (or send_from_directory) so the name cannot leave the folder:',
        '```python',
        'name = secure_filename(request.args["name"])',
        'return send_from_directory(UPLOAD_DIR, name)',
        '```',
      ].join('\n'),
    },
  },
  'supabase-filter-injection': {
    what: 'The table name or filter string comes from the request, so a caller can read other tables or widen a query (and with the service-role key nothing else stops them).',
    fix: {
      generic: [
        'Map the request value to a fixed allowlist and use typed filters:',
        '```ts',
        'const TABLES = [\'posts\', \'tags\'];',
        'if (!TABLES.includes(table)) return new Response(\'bad request\', { status: 400 });',
        'await supabase.from(table).select(\'*\').ilike(\'title\', `%${q}%`);',
        '```',
      ].join('\n'),
    },
  },
};
