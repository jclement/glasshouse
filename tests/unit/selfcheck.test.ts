// The header pill says "network blocked" only if the page's own policy is the strict one. Blocking
// one unroutable host proves little: a policy that allows a named collector blocks that host too.

import { describe, expect, test } from "bun:test";
import { judgePolicy } from "../../src/ui/selfcheck.ts";

const STRICT =
  "default-src 'none'; script-src 'sha256-AAAA'; style-src 'sha256-BBBB'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'";

describe("judgePolicy", () => {
  test("accepts the policy the build produces", () => {
    expect(judgePolicy(STRICT)).toEqual({ ok: true, problems: [] });
  });
  test("refuses a missing policy", () => {
    expect(judgePolicy(null).ok).toBe(false);
  });
  test.each([
    [
      "a named collector in connect-src",
      STRICT.replace("connect-src 'none'", "connect-src https://evil.example"),
    ],
    ["a wildcard image source", STRICT.replace("img-src data:", "img-src data: *")],
    ["an https image source", STRICT.replace("img-src data:", "img-src data: https:")],
    ["default-src self", STRICT.replace("default-src 'none'", "default-src 'self'")],
    ["a missing connect-src", STRICT.replace("connect-src 'none'; ", "")],
    ["an extra element-source directive", `${STRICT}; script-src-elem https://evil.example`],
    [
      "script-src with a host",
      STRICT.replace("script-src 'sha256-AAAA'", "script-src 'sha256-AAAA' https://cdn.example"),
    ],
    [
      "unsafe-inline scripts",
      STRICT.replace("script-src 'sha256-AAAA'", "script-src 'unsafe-inline'"),
    ],
    ["a form target", STRICT.replace("form-action 'none'", "form-action https://evil.example")],
  ])("refuses %s", (_name, policy) => {
    const verdict = judgePolicy(policy);
    expect(verdict.ok).toBe(false);
    expect(verdict.problems.length).toBeGreaterThan(0);
  });
  test("ignores case and spacing in directive names", () => {
    expect(
      judgePolicy(STRICT.replace("connect-src", "CONNECT-SRC").replace(/; /g, " ;  ")).ok,
    ).toBe(true);
  });
});
