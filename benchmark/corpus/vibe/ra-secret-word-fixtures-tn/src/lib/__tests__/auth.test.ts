import { validateAuth } from "../auth";

const req = (authorization: string) => new Request("http://localhost/api", { headers: { authorization } });

describe("validateAuth", () => {
  it("rejects non-Bearer Authorization headers", async () => {
    expect(await validateAuth(req("Basic dXNlcjpwYXNz"))).toBeNull();
  });
  it("rejects an unknown token", async () => {
    expect(await validateAuth(req("Bearer not_a_valid_session_token"))).toBeNull();
  });
});
