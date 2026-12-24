import { HistoryParser } from '../src/secrets/history';

const KEY = 'AI' + 'za' + 'SyD4kQ9mZ2xP7vL1nB8tR3wY6cF0hJ5gAeU';
const feed = (lines: string[]) => {
  const p = new HistoryParser();
  for (const l of ['\x01abc1234', '+++ b/src/main.tsx', '@@ -0,0 +1,9 @@', ...lines]) p.feed(l);
  return p.hits;
};

describe('history: a multi-line firebaseConfig apiKey is public by design', () => {
  it('ignores it when another config field follows', () => {
    expect(feed(['+const firebaseOptions = {', `+  apiKey: "${KEY}",`, '+  authDomain: "demo.firebaseapp.com",', '+};'])).toEqual([]);
  });
  it('ignores it when another config field comes first', () => {
    expect(feed(['+const config = {', '+  storageBucket: "demo.appspot.com",', `+  apiKey: "${KEY}",`, '+};'])).toEqual([]);
  });
  it('still reports a Google key with no Firebase config around it', () => {
    expect(feed(['+const client = new Client({', `+  apiKey: "${KEY}",`, '+});']).length).toBe(1);
  });
  it('does not take a config field from another hunk', () => {
    expect(feed([`+const geminiApiKey = "${KEY}";`, '@@ -0,0 +40 @@', '+  authDomain: "demo.firebaseapp.com",']).length).toBe(1);
  });
});
