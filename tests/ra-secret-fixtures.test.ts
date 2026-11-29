import { detectSecrets } from '../src/secrets/detect';

const secret = (line: string) => detectSecrets(line).filter((h) => h.confidence === "high").map((h) => h.id);

describe('secret fixtures written in words (real-app review, 0.7.1)', () => {
  it('Bearer not_a_valid_token and Basic user:pass are fixtures', () => {
    expect(secret('headers: { Authorization: "Bearer not_a_valid_l402_token" }')).toEqual([]);
    expect(secret("makeRequest('Basic dXNlcjpwYXNz')")).toEqual([]);
  });
  it('a real-looking bearer token and real basic credentials stay', () => {
    expect(secret('Authorization: "Bearer 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"')).toEqual(['bearer-token']);
    expect(secret("'Basic " + Buffer.from('svc-deploy:Xk9#mQ2!vL7p').toString('base64') + "'")).toEqual(['basic-auth-header']);
  });
});
