// Proves, from inside the page, that the browser is refusing to let this page talk to the network.
//
// The page ships a Content-Security-Policy with `connect-src 'none'` and `img-src data: blob:`.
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
    `A fetch request to an outside host ${fetchOutcome}${fetchBlocked ? " (CSP connect-src)" : ""}`,
  );

  const imageViolation = waitForViolation("img-src", 1500);
  const image = new Image();
  image.src = "https://probe.invalid/pixel.png";
  const imageBlocked = await imageViolation;
  details.push(
    `image load from an outside host ${imageBlocked ? "was refused (CSP img-src)" : "was NOT blocked"}`,
  );

  const policy = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  details.push(
    policy
      ? "Content-Security-Policy is present in the page"
      : "NO Content-Security-Policy in the page",
  );

  return { blocked: fetchBlocked && imageBlocked && policy !== null, details };
}
