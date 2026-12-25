// The MCP registry rejects a publish when server.json and the npm package disagree.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const pkg = require('../package.json') as { name: string; version: string; mcpName: string };
// eslint-disable-next-line @typescript-eslint/no-var-requires
const server = require('../server.json') as {
  name: string;
  version: string;
  description: string;
  packages: { identifier: string; version: string }[];
};

describe('server.json', () => {
  it('has the same names as package.json', () => {
    expect(server.name).toBe(pkg.mcpName);
    expect(server.packages.map((p) => p.identifier)).toEqual([pkg.name]);
  });

  it('has the same version as package.json', () => {
    expect(server.version).toBe(pkg.version);
    expect(server.packages.map((p) => p.version)).toEqual([pkg.version]);
  });

  it('keeps the description within the registry limit of 100 characters', () => {
    expect(server.description.length).toBeLessThanOrEqual(100);
  });
});
