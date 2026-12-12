// The Verify tab: what this copy is, whether the browser is really blocking the network, and how
// to check that the file in front of you is the one published on GitHub.

import { COMMIT, REPO_URL, SITE_URL, VERSION } from "../core/constants.ts";
import { runSelfTests } from "../core/selftest.ts";
import { h, replace } from "./dom.ts";
import type { NetworkProbe } from "./selfcheck.ts";
import { notice } from "./widgets.ts";

/** The exact commit this file was built from, so the rebuild below does not depend on a tag. */
const BUILT_FROM = /^[0-9a-f]{40}$/.test(COMMIT) ? COMMIT : `v${VERSION}`;

const VERIFY_STEPS = `# 1. Fetch the published file and the checksums, and compare
curl -fsSLO ${SITE_URL}crypt.html
curl -fsSLO ${SITE_URL}SHA256SUMS
shasum -a 256 crypt.html          # matches SHA256SUMS: the download arrived intact
                                  # (both came from the site; steps 2 and 3 check the source)

# 2. Tagged releases only: check that GitHub's build attested to exactly this file (needs gh)
gh attestation verify crypt.html --repo jclement/glasshouse

# 3. Or rebuild it yourself from source and compare (needs mise)
git clone ${REPO_URL}.git && cd glasshouse
git checkout ${BUILT_FROM}
export MISE_DISABLE_TOOLS=npm:wrangler   # only needed for deploying
mise run setup
# The site address is part of the file, so name the one this copy was built for
unset CRYPT_COMMIT
CRYPT_SITE=${SITE_URL} mise run build
shasum -a 256 dist/crypt.html     # same hash: the site is the source

# 4. Then keep crypt.html. Open it from disk, offline. It never needs the site again.`;

/** Mounts the Verify tab. `probe` resolves when the network self-probe has finished. */
export function mountAbout(root: HTMLElement, probe: Promise<NetworkProbe>): void {
  const probeBox = h("div", {}, notice("info", "Checking what the browser lets this page do…"));
  void probe.then((result) => {
    replace(
      probeBox,
      notice(
        result.blocked ? "ok" : "error",
        result.blocked
          ? "The browser is refusing the requests this page tries to make to outside hosts (connections and images), and the page's own security policy is the strict one. A page can still navigate away to another address, which the browser cannot block; the source audit and the open code are what check that."
          : "This copy is NOT sandboxed by its security policy. Do not enter real secrets; get the file from the repository instead.",
      ),
      h("ul", { class: "plain" }, ...result.details.map((line) => h("li", {}, line))),
    );
  });

  const testOutput = h("div", {});
  const testButton = h("button", { type: "button" }, "Run self-tests in this browser");
  testButton.addEventListener("click", async () => {
    testButton.disabled = true;
    replace(testOutput, "Running…");
    const results = await runSelfTests();
    replace(
      testOutput,
      h(
        "ul",
        { class: "plain" },
        ...results.map((result) =>
          h(
            "li",
            { class: result.passed ? "pass" : "fail" },
            `${result.passed ? "PASS" : "FAIL"}  ${result.name}${result.passed ? "" : `: ${result.detail}`}`,
          ),
        ),
      ),
    );
    testButton.disabled = false;
  });

  replace(
    root,
    h(
      "div",
      { class: "split" },
      h(
        "section",
        { class: "card" },
        h("h2", {}, "This copy"),
        h(
          "dl",
          { class: "facts" },
          h("dt", {}, "Version"),
          h("dd", { class: "mono" }, VERSION),
          h("dt", {}, "Commit"),
          h("dd", { class: "mono" }, COMMIT),
          h("dt", {}, "Source"),
          h(
            "dd",
            {},
            h("a", { href: REPO_URL, target: "_blank", rel: "noopener noreferrer" }, REPO_URL),
          ),
          h("dt", {}, "Format"),
          h("dd", { class: "mono" }, "crypt/1: scrypt + XChaCha20-Poly1305"),
        ),
        h("h3", {}, "Network lockdown"),
        h(
          "p",
          { class: "hint" },
          "This page carries a security policy that forbids network requests. These checks try to break it and report what the browser did.",
        ),
        probeBox,
        h("h3", {}, "Self-tests"),
        h("div", { class: "actions" }, testButton),
        testOutput,
      ),
      h(
        "section",
        { class: "card" },
        h("h2", {}, "Check this is the published code"),
        h(
          "p",
          {},
          "A web page cannot prove what it is from the inside, so check it from the outside. The file is a single HTML document and its hash is published with every release.",
        ),
        h("pre", { class: "code" }, VERIFY_STEPS),
        h("h3", {}, "What this does not protect against"),
        h(
          "ul",
          {},
          h(
            "li",
            {},
            "A compromised computer or browser, or a browser extension: extensions can read this page and what you type. For real secrets use a clean profile or private window with extensions off, or a saved local copy of crypt.html opened that way.",
          ),
          h("li", {}, "Anyone who holds both the sheet and the passphrase."),
          h("li", {}, "Loss of the passphrase: there is no recovery. That is the design."),
          h("li", {}, "Bugs: this has not had an independent security audit."),
        ),
      ),
    ),
  );
}
