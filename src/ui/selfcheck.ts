// Proves, from inside the page, that the browser is refusing to let this page talk to the network.
//
// The page ships a Content-Security-Policy with `connect-src 'none'` and `img-src data:`.
// This module deliberately TRIES to make requests and checks that the browser stops them. The
// attempts never leave the machine: a CSP block happens before any connection is opened. If the
// block does not happen (the policy is missing or was stripped), the UI says so loudly, because
// then the "nothing leaves this page" promise is not enforced by the browser.
//
// This file and scripts/audit.ts are the only places allowed to use fetch or Image; the audit
// fails the build if any other source file reaches for a network API.

export interface NetworkProbe {
  /** True only if the browser reported blocking our attempts. */
  blocked: boolean;
  /** One line per probe, for the Verify tab. */
  details: string[];
}

function waitForViolation(directive: string, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const finish = (seen: boolean) => {
      document.removeEventListener("securitypolicyviolation", onViolation);
      clearTimeout(timer);
      resolve(seen);
    };
    const onViolation = (event: SecurityPolicyViolationEvent) => {
      if (event.effectiveDirective.startsWith(directive)) finish(true);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    document.addEventListener("securitypolicyviolation", onViolation);
  });
}

/** Directives that must be exactly this, with no other source, for the page to be sandboxed. */
const REQUIRED_DIRECTIVES: Record<string, string> = {
  "default-src": "'none'",
  "connect-src": "'none'",
  "img-src": "data:",
  "form-action": "'none'",
  "base-uri": "'none'",
  "object-src": "'none'",
  "frame-src": "'none'",
};

/**
 * Reads the policy text and says whether it is the strict one. Blocking probe.invalid proves
 * little on its own: a policy that allows one named host blocks that too. So the directives are
 * compared exactly, and any directive not listed (script-src-elem, worker-src, ...) must also
 * allow nothing but 'none' or 'self'-less hashes.
 */
export function judgePolicy(content: string | null): { ok: boolean; problems: string[] } {
  if (content === null) return { ok: false, problems: ["no policy in the page"] };
  const problems: string[] = [];
  const seen = new Map<string, string>();
  for (const part of content.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    const name = tokens.shift()?.toLowerCase();
    if (name && !seen.has(name)) seen.set(name, tokens.join(" "));
  }
  for (const [name, wanted] of Object.entries(REQUIRED_DIRECTIVES)) {
    const got = seen.get(name);
    if (got !== wanted) problems.push(`${name} is ${got === undefined ? "missing" : `"${got}"`}`);
  }
  for (const [name, value] of seen) {
    if (name in REQUIRED_DIRECTIVES) continue;
    // Anything else may only restrict (a hash or nonce for our own script and style, or 'none').
    const loose = value
      .split(/\s+/)
      .filter(Boolean)
      .filter((source) => !/^'(none|sha256-[A-Za-z0-9+/=]+|unsafe-hashes)'$/.test(source));
    if (loose.length > 0) problems.push(`${name} allows ${loose.join(" ")}`);
  }
  return { ok: problems.length === 0, problems };
}

/** Attempts a fetch and an image load to an unroutable host and reports whether CSP blocked both. */
export async function probeNetwork(): Promise<NetworkProbe> {
  const details: string[] = [];

  const fetchViolation = waitForViolation("connect-src", 1500);
  let fetchOutcome = "was NOT blocked";
  try {
    await fetch("https://probe.invalid/", { mode: "no-cors", cache: "no-store" });
  } catch {
    fetchOutcome = "was refused";
  }
  const fetchBlocked = (await fetchViolation) && fetchOutcome === "was refused";
  details.push(
    `A request to an outside host ${fetchOutcome}${fetchBlocked ? " (CSP connect-src)" : ""}`,
  );

  const imageViolation = waitForViolation("img-src", 1500);
  const image = new Image();
  image.src = "https://probe.invalid/pixel.png";
  const imageBlocked = await imageViolation;
  details.push(
    `image load from an outside host ${imageBlocked ? "was refused (CSP img-src)" : "was NOT blocked"}`,
  );

  const policy = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  const verdict = judgePolicy(policy?.getAttribute("content") ?? null);
  details.push(
    verdict.ok
      ? "The page's Content-Security-Policy forbids every outside connection, image, script and frame"
      : `The page's Content-Security-Policy is NOT the strict one: ${verdict.problems.join("; ")}`,
  );

  return { blocked: fetchBlocked && imageBlocked && verdict.ok, details };
}
