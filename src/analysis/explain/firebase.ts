import type { RuleTemplate } from './types';

const FS_SNIPPET = [
  '```',
  'rules_version = \'2\';',
  'service cloud.firestore {',
  '  match /databases/{database}/documents {',
  '    match /users/{userId}/{document=**} {',
  '      allow read, write: if request.auth != null && request.auth.uid == userId;',
  '    }',
  '  }',
  '}',
  '```',
].join('\n');

const RTDB_SNIPPET = [
  '```json',
  '{ "rules": { "users": { "$uid": { ".read": "auth != null && auth.uid === $uid", ".write": "auth != null && auth.uid === $uid" } } } }',
  '```',
].join('\n');

export const FIREBASE_RULES: Record<string, RuleTemplate> = {
  'firebase-rules-open': {
    what: 'Your Firebase rules allow anyone on the internet, signed in or not, to read and write this data.',
    fix: { generic: `Require sign-in and ownership instead of \`if true\`:\n${FS_SNIPPET}\nThen deploy with \`firebase deploy --only firestore:rules\`.`, firebase: `Require sign-in and ownership instead of \`if true\`:\n${FS_SNIPPET}\nThen deploy with \`firebase deploy --only firestore:rules,storage\`.` },
  },
  'firebase-rules-not-committed': {
    what: 'Your app writes to Firebase straight from the browser, and no security rules file is in the project, so nothing here shows who is allowed to read or change that data.',
    fix: { generic: `Keep the rules in the repo and deploy them, so they can be reviewed:\n${FS_SNIPPET}\nThen deploy with \`firebase deploy --only firestore:rules,storage\`, and check in the Firebase console that the live rules are not test mode.` },
  },
  'firebase-rules-open-read': {
    what: 'Anyone can read this data without signing in, so a stranger can download every document or file in it.',
    fix: { generic: `Allow public reads only for data that is truly public, and require ownership for the rest:\n${FS_SNIPPET}` },
  },
  'firebase-rules-auth-only': {
    what: 'Any signed-in user, including a throwaway account anyone can create, can read or change every record, not just their own.',
    fix: { generic: `Compare the signed-in user to the record owner, not just \`request.auth != null\`:\n${FS_SNIPPET}` },
  },
  'firebase-rules-recursive-wildcard': {
    what: 'A recursive wildcard match covers every document below it, so a single loose rule can expose collections you forgot about.',
    fix: { generic: 'Replace `{document=**}` at a high level with explicit `match` blocks per collection, each with its own owner check, and deny everything else by default.' },
  },
  'firebase-rules-test-mode': {
    what: 'Test-mode rules (open until a date) are still in place, so anyone can read and write your data and it may silently expire or stay open.',
    fix: { generic: `Replace the date-based rule with real ownership rules before launch:\n${FS_SNIPPET}` },
  },
  'firebase-rtdb-open': {
    what: 'Your Realtime Database rules allow anyone to read and write the whole database from the browser.',
    fix: { generic: `Scope rules to the signed-in owner:\n${RTDB_SNIPPET}` },
  },
  'firebase-rtdb-auth-only': {
    what: 'Any signed-in user can read or change the whole Realtime Database, not just their own data.',
    fix: { generic: `Compare \`auth.uid\` to the owning path:\n${RTDB_SNIPPET}` },
  },
  'firebase-rtdb-test-mode': {
    what: 'Test-mode Realtime Database rules are still active, so the data is open to anyone.',
    fix: { generic: `Replace them with owner-scoped rules:\n${RTDB_SNIPPET}` },
  },
  'firebase-no-rules-file': {
    what: 'No Firebase security rules are in the repo, so the deployed rules are unknown and may still be wide open.',
    fix: { generic: `Commit \`firestore.rules\` (and \`storage.rules\`) and deploy them from CI so the repo is the source of truth. Start from a deny-by-default rule:\n${FS_SNIPPET}` },
  },
  'firebase-service-account-committed': {
    what: 'A Firebase service account key is in the repo; whoever can read it has full admin access to your Firebase project and its data.',
    fix: { generic: 'Delete the key in Google Cloud (IAM, Service accounts, Keys) right away, remove the file from git history, add it to `.gitignore`, and load a new key from an environment secret on the server only.' },
  },
  'firebase-emulator-open-access': {
    what: 'The Firebase emulator confirmed that an unauthenticated request can read or write data under your rules.',
    fix: { generic: `Tighten the rule the emulator hit so it requires sign-in and ownership:\n${FS_SNIPPET}` },
    live: true,
  },
  'firebase-emulator-owner-check-missing': {
    what: 'The Firebase emulator confirmed that a signed-in user can read or write another user\'s data under your rules.',
    fix: { generic: `Add the owner check to the rule the emulator hit:\n${FS_SNIPPET}` },
    live: true,
  },
};
