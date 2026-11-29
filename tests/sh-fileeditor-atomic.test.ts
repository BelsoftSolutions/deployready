import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { FileEditor } from '../src/agent/FileEditor';

const mockRename = { impl: null as null | ((a: string, b: string) => void) };
jest.mock('fs', () => {
  const real = jest.requireActual('fs');
  return { ...real, renameSync: (a: string, b: string) => (mockRename.impl ? mockRename.impl(a, b) : real.renameSync(a, b)) };
});

const posix = process.platform !== 'win32';

function tmpProject(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sh-atomic-'));
}
const leftovers = (dir: string) => fs.readdirSync(dir).filter((n) => n.endsWith('.tmp'));

describe('FileEditor atomic writes', () => {
  afterEach(() => {
    mockRename.impl = null;
  });

  it('writes the new content and leaves no temp file', async () => {
    const root = tmpProject();
    fs.writeFileSync(path.join(root, 'a.js'), 'l1\nl2\n');
    await new FileEditor(root).replaceLines('a.js', 2, 2, 'L2');
    expect(fs.readFileSync(path.join(root, 'a.js'), 'utf8')).toBe('l1\nL2\n');
    expect(leftovers(root)).toEqual([]);
  });

  (posix ? it : it.skip)('keeps the original file mode', async () => {
    const root = tmpProject();
    const f = path.join(root, 'run.sh');
    fs.writeFileSync(f, 'a\nb\n');
    fs.chmodSync(f, 0o750);
    await new FileEditor(root).replaceLines('run.sh', 1, 1, 'A');
    expect(fs.statSync(f).mode & 0o777).toBe(0o750);
  });

  it('on a failed rename leaves the original intact and removes the temp file', async () => {
    const root = tmpProject();
    const f = path.join(root, 'a.js');
    fs.writeFileSync(f, 'orig\n');
    mockRename.impl = () => {
      throw Object.assign(new Error('boom'), { code: 'EIO' });
    };
    await expect(new FileEditor(root).replaceLines('a.js', 1, 1, 'new')).rejects.toThrow('boom');
    mockRename.impl = null;
    expect(fs.readFileSync(f, 'utf8')).toBe('orig\n');
    expect(leftovers(root)).toEqual([]);
  });

  it('retries EPERM/EBUSY up to 3 times then succeeds', async () => {
    const root = tmpProject();
    const f = path.join(root, 'a.js');
    fs.writeFileSync(f, 'orig\n');
    const real = jest.requireActual('fs').renameSync as (a: string, b: string) => void;
    let calls = 0;
    mockRename.impl = (a, b) => {
      if (calls++ < 3) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
      return real(a, b);
    };
    await new FileEditor(root).replaceLines('a.js', 1, 1, 'new');
    mockRename.impl = null;
    expect(calls).toBe(4);
    expect(fs.readFileSync(f, 'utf8')).toBe('new\n');
  });
});
