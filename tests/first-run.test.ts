import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { scanRefusal } from '../src/cli/scanGuard';
import { hint, selfCommand } from '../src/utils/selfCommand';
import { FileWalker } from '../src/utils/FileWalker';

describe('next-command hints', () => {
  it('match the way DeployReady was started', () => {
    const npxDir = path.join('home', '.npm', '_npx', 'abc', 'node_modules', 'deployready', 'dist', 'utils');
    expect(selfCommand(npxDir, {})).toBe('npx deployready@latest');
    expect(selfCommand('C:\\Users\\a\\AppData\\Local\\npm-cache\\_npx\\abc\\node_modules', {})).toBe('npx deployready@latest');
    expect(selfCommand('/app/node_modules/deployready/dist/utils', { npm_command: 'exec' })).toBe('npx deployready');
    expect(selfCommand('/usr/lib/node_modules/deployready/dist/utils', {})).toBe('deployready');
    expect(selfCommand('/repo/dist/utils', { npm_command: 'run-script' })).toBe('deployready');
  });

  it('rewrite commands only, not file names or package names', () => {
    const self = 'npx deployready@latest';
    expect(hint('Run `deployready verify <id>` or: deployready --deep', self)).toBe('Run `npx deployready@latest verify <id>` or: npx deployready@latest --deep');
    expect(hint('npx deployready analyze', 'deployready')).toBe('npx deployready analyze');
    expect(hint('npx deployready analyze', self)).toBe('npx deployready analyze');
    expect(hint('# deployready-hook ~/.deployready state', self)).toBe('# deployready-hook ~/.deployready state');
  });
});

describe('home-folder guard', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-home-'));
  const project = path.join(home, 'app');
  fs.mkdirSync(project);

  it('refuses the home folder, its parents and a filesystem root', () => {
    for (const dir of [home, path.dirname(home), path.parse(home).root]) {
      expect(scanRefusal('quick', dir, {}, home)).toMatch(/Not scanning/);
    }
    expect(scanRefusal('analyze', home, {}, home)).toMatch(/deployready analyze path\/to\/your-project/);
  });

  it('allows a project, CI, the override and commands that do not scan', () => {
    expect(scanRefusal('quick', project, {}, home)).toBeUndefined();
    expect(scanRefusal('quick', home, { CI: 'true' }, home)).toBeUndefined();
    expect(scanRefusal('quick', home, { DEPLOYREADY_SCAN_HOME: '1' }, home)).toBeUndefined();
    expect(scanRefusal('mcp', home, {}, home)).toBeUndefined();
  });
});

describe('Windows line endings', () => {
  it('are read as LF, keeping line numbers', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-crlf-'));
    const absPath = path.join(dir, 'a.py');
    fs.writeFileSync(absPath, 'a = 1\r\nb = 2\r\n');
    await expect(FileWalker.read({ absPath } as never)).resolves.toBe('a = 1\nb = 2\n');
  });
});
