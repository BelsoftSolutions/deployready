/**
 * firebase-rules-not-committed: the app talks to Firestore / Storage from the browser with the client SDK (setDoc, addDoc, updateDoc, deleteDoc, uploadBytes ...)
 * and the repository holds no security rules file at all (no firestore.rules, storage.rules, database.rules.json, no `rules` entry in firebase.json).
 * The client SDK is only as safe as the rules deployed to the Firebase project, and nothing in the repository shows what they are (or that they are not the
 * test-mode template). A warning to review, never critical: the rules may live only in the Firebase console.
 */
import type { Finding } from '../../types';
import { makeFinding } from '../../utils/finding';
import { isTestPath } from '../../utils/pathContext';
import { readFirebaseFiles, isRulesFile } from '../../firebase/static';

const CLIENT_IMPORT_RE = /from\s+['"]firebase\/(?:firestore|storage|database)(?:\/lite)?['"]|require\(\s*['"]firebase\/(?:firestore|storage|database)['"]\s*\)|from\s+['"]@react-native-firebase\/(?:firestore|storage)['"]/;
const COMPAT_RE = /from\s+['"]firebase\/compat\/(?:app|firestore|storage)['"]|require\(\s*['"]firebase\/compat\/\w+['"]\s*\)|from\s+['"]firebase['"]/;
const WRITE_CALL_RE = /\b(?:setDoc|addDoc|updateDoc|deleteDoc|writeBatch|runTransaction|uploadBytes|uploadBytesResumable|uploadString|deleteObject)\s*\(|\.(?:collection|doc)\s*\([^)]*\)(?:\s*\.\s*\w+\s*\([^)]*\))*\s*\.\s*(?:add|set|update|delete)\s*\(/;
/** Server / tooling code that uses the Admin SDK or runs outside the browser. */
const SERVER_PATH_RE = /(?:^|\/)(?:functions|server|backend|api|scripts?|tools?|seed\w*|migrations?|cloud-?functions?|admin-sdk)\//i;

export async function firebaseNoRulesFile(root: string, sources: ReadonlyMap<string, string>): Promise<Finding[]> {
  let hit: { file: string; line: number } | null = null;
  for (const [rel, src] of sources) {
    if (!/\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(rel) || isTestPath(rel) || SERVER_PATH_RE.test(rel)) continue;
    if (/firebase-admin/.test(src)) continue;
    if (!CLIENT_IMPORT_RE.test(src) && !COMPAT_RE.test(src)) continue;
    const m = WRITE_CALL_RE.exec(src);
    if (!m) continue;
    const line = src.slice(0, m.index).split('\n').length;
    if (!hit || rel < hit.file) hit = { file: rel, line };
  }
  if (!hit) return [];
  const { files } = await readFirebaseFiles(root);
  for (const f of files) {
    if (isRulesFile(f.relPath) || /(?:^|[.-])database[.-]rules\.json$/i.test(f.relPath)) return [];
    if (/(?:^|\/)firebase\.json$/.test(f.relPath) && /"rules"\s*:/.test(f.source)) return [];
  }
  return [
    makeFinding({
      rule: 'firebase-rules-not-committed',
      title: 'Firebase client writes to Firestore / Storage but no security rules file is committed',
      severity: 'warning',
      category: 'security',
      source: 'static',
      file: hit.file,
      line: hit.line,
      owasp: 'A01:2025',
      cwe: 'CWE-284',
      description:
        'The browser code writes to Firestore or Cloud Storage with the Firebase client SDK, and the repository holds no firestore.rules, storage.rules or database.rules.json. ' +
        'Everything the browser can do is decided by the rules deployed to the Firebase project, and nothing here shows what they are: if they are still the test-mode template or an open rule, anyone with your public Firebase config can read, change or delete your data.',
      recommendation:
        'Keep the rules in the repository (firebase init firestore / storage) and deploy them with the CLI so they can be reviewed: require sign-in and compare request.auth.uid to the owner of each document. In the Firebase console, check that the current rules are not test mode.',
      evidence: 'firebase client SDK write call; no *.rules file in the project',
    }),
  ];
}
