import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ConfigManager, resetConfigWarnings } from '../src/config/ConfigManager';

const posix = process.platform !== 'win32';
let home: string;
let stderr: string;

function writeCfg(obj: unknown, mode = 0o600, dirMode = 0o700): string {
  const dir = path.join(home, '.deployready');
  fs.mkdirSync(dir, { recursive: true });
  const f = path.join(dir, 'config.json');
  fs.writeFileSync(f, typeof obj === 'string' ? obj : JSON.stringify(obj));
  if (posix) {
    fs.chmodSync(f, mode);
    fs.chmodSync(dir, dirMode);
  }
  return f;
}

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cfg-'));
  jest.spyOn(require('os') as typeof os, 'homedir').mockReturnValue(home);
  stderr = '';
  jest.spyOn(process.stderr, 'write').mockImplementation(((s: string) => {
    stderr += s;
    return true;
  }) as never);
  resetConfigWarnings();
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.OPENAI_API_KEY;
});
afterEach(() => jest.restoreAllMocks());

describe('ConfigManager validation', () => {
  it('loads a valid config unchanged and is silent', async () => {
    writeCfg({ model: 'openai', ollamaPort: 1234, defaultPorts: [3000] });
    const c = await ConfigManager.load();
    expect(c.model).toBe('openai');
    expect(c.ollamaPort).toBe(1234);
    expect(c.defaultPorts).toEqual([3000]);
    expect(stderr).toBe('');
  });

  it('resets only invalid fields, warns once, and never prints values', async () => {
    const secret = 'sk-' + 'ant-' + 'x'.repeat(20);
    writeCfg({ model: 'claude', ollamaPort: secret, defaultPorts: 'nope', ollamaModel: 'phi3', warnBeforeExternalSend: false });
    const c = await ConfigManager.load();
    await ConfigManager.load();
    expect(c.ollamaPort).toBe(11434);
    expect(Array.isArray(c.defaultPorts)).toBe(true);
    expect(c.ollamaModel).toBe('phi3');
    expect(c.warnBeforeExternalSend).toBe(false);
    expect(stderr).toContain('ollamaPort');
    expect(stderr).toContain('defaultPorts');
    expect(stderr).not.toContain(secret);
    expect(stderr.match(/invalid value/g)).toHaveLength(1);
  });

  it('does not crash on malformed JSON or a non-object and does not echo content', async () => {
    const secret = 'sk-' + 'ant-' + 'y'.repeat(20);
    writeCfg(`{"claudeApiKey": "${secret}" oops`);
    const c = await ConfigManager.load();
    expect(c.model).toBe('claude');
    expect(stderr).not.toContain(secret);
    resetConfigWarnings();
    writeCfg('[1,2]');
    expect((await ConfigManager.load()).model).toBe('claude');
  });

  it('ignores a cliCommand with shell metacharacters', async () => {
    writeCfg({ cliCommand: '/usr/bin/claude; rm -rf ~' });
    const c = await ConfigManager.load();
    expect(c.cliCommand).toBeNull();
    expect(stderr).toContain('metacharacters');
  });

  it('keeps a plain absolute cliCommand', async () => {
    const cmd = posix ? '/usr/local/bin/claude' : 'C:\\Program Files\\claude\\claude.exe';
    writeCfg({ cliCommand: cmd });
    expect((await ConfigManager.load()).cliCommand).toBe(cmd);
  });

  (posix ? it : it.skip)('tightens group/world readable config file and dir to 0600/0700', async () => {
    const f = writeCfg({ model: 'claude' }, 0o644, 0o755);
    await ConfigManager.load();
    expect(fs.statSync(f).mode & 0o777).toBe(0o600);
    expect(fs.statSync(path.dirname(f)).mode & 0o777).toBe(0o700);
    expect(stderr).toContain('restricting');
  });

  (posix ? it : it.skip)('ignores cliCommand when the file was world-writable', async () => {
    writeCfg({ cliCommand: '/usr/local/bin/claude' }, 0o666, 0o755);
    const c = await ConfigManager.load();
    expect(c.cliCommand).toBeNull();
    expect(stderr).toContain('writable by other users');
  });
});
