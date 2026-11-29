import { EndpointMapper } from '../src/dynamic/EndpointMapper';

describe('EndpointMapper.unrequestable hardening', () => {
  const bad = [
    '//evil.example/x',
    '/a\\b',
    '/%2F%2Fevil.example',
    '/x%2f%2fevil',
    '/a%5Cb',
    '/a/%2E%2E/b',
    '/a/%2e%2e%2fb',
    '/a/../b',
    '/..',
    '/a/..%2f',
    '/\\evil.example',
  ];
  it.each(bad)('rejects %s', (p) => {
    expect(EndpointMapper.unrequestable(p)).not.toBeNull();
  });

  it.each(['/api/users', '/a/b?x=1', '/', '/health', '/v1/items/list', '/file.v2..txt'.replace('..', '.')])('accepts %s', (p) => {
    expect(EndpointMapper.unrequestable(p)).toBeNull();
  });
});
