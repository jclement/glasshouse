// Entry point: builds the page chrome, wires the tabs, and starts the network self-probe.

import { COMMIT, VERSION } from "./core/constants.ts";
import taglinesText from "./taglines.txt";
import { mountAbout } from "./ui/about.ts";
import { mountDecrypt } from "./ui/decrypt.ts";
import { h, replace } from "./ui/dom.ts";
import { mountEncrypt } from "./ui/encrypt.ts";
import { type NetworkProbe, probeNetwork } from "./ui/selfcheck.ts";

type TabName = "encrypt" | "decrypt" | "verify";

const TABS: Array<[TabName, string]> = [
  ["encrypt", "Encrypt"],
  ["decrypt", "Decrypt"],
  ["verify", "Verify"],
];

function randomTagline(): string {
  const lines = taglinesText.split("\n").filter((line) => line.trim() !== "");
  return lines[Math.floor(Math.random() * lines.length)] ?? "";
}

function start(): void {
  const app = document.getElementById("app");
  if (!app) return;

  const panels: Record<TabName, HTMLElement> = {
    encrypt: h("main", { id: "panel-encrypt", role: "tabpanel" }),
    decrypt: h("main", { id: "panel-decrypt", role: "tabpanel" }),
    verify: h("main", { id: "panel-verify", role: "tabpanel" }),
  };
  const tabButtons = new Map<TabName, HTMLButtonElement>();
  const networkPill = h(
    "span",
    {
      class: "pill pill-wait",
      title: "Whether the browser is blocking all network access from this page",
    },
    "checking network…",
  );

  let decryptTab: { stop(): void } | null = null;
  const select = (name: TabName) => {
    // The camera must not keep running behind a tab that is not showing.
    if (name !== "decrypt") decryptTab?.stop();
    for (const [tab, panel] of Object.entries(panels) as Array<[TabName, HTMLElement]>) {
      panel.hidden = tab !== name;
      tabButtons.get(tab)?.setAttribute("aria-selected", String(tab === name));
    }
  };
  const tabs = h(
    "nav",
    { class: "tabs", role: "tablist" },
    ...TABS.map(([name, text]) => {
      const button = h(
        "button",
        { type: "button", role: "tab", "aria-controls": `panel-${name}` },
        text,
      );
      button.addEventListener("click", () => select(name));
      tabButtons.set(name, button);
      return button;
    }),
  );

  const probe: Promise<NetworkProbe> = probeNetwork();
  void probe.then((result) => {
    networkPill.className = `pill ${result.blocked ? "pill-ok" : "pill-bad"}`;
    networkPill.textContent = result.blocked ? "network blocked" : "NOT SANDBOXED";
  });

  const encrypt = mountEncrypt(panels.encrypt);
  const decrypt = mountDecrypt(panels.decrypt);
  decryptTab = decrypt;
  mountAbout(panels.verify, probe);
  // A browser can keep a page it has left and bring it back whole on Back, secret and words
  // included, with the idle timer frozen meanwhile. So leaving forgets.
  window.addEventListener("pagehide", () => {
    encrypt.wipe();
    decrypt.wipe();
  });

  replace(
    app,
    h(
      "header",
      { class: "topbar no-print" },
      h("span", { class: "brand" }, "glasshouse"),
      h("span", { class: "brand-sub" }, "break-glass sheets"),
      tabs,
      networkPill,
    ),
    panels.encrypt,
    panels.decrypt,
    panels.verify,
    h(
      "footer",
      { class: "footer no-print" },
      `(C) 2026 Jeff Clement, v${VERSION} (${COMMIT.slice(0, 7)})  ·  ${randomTagline()}`,
    ),
  );

  // A scanned QR code opens this page with the payload in the URL fragment. Use it once, then take
  // it out of the address bar so it is not left in the tab's URL (history may already hold the
  // first visit; shares are therefore printed as plain text, not links).
  const consumeFragment = () => {
    const fragment = location.hash.slice(1);
    if (fragment.length === 0) return false;
    try {
      history.replaceState(null, "", `${location.pathname}${location.search}`);
    } catch {
      // Some file:// contexts refuse; the page still works, the fragment just stays in the bar.
    }
    select("decrypt");
    decrypt.add(fragment, true);
    return true;
  };
  window.addEventListener("hashchange", consumeFragment);
  if (!consumeFragment()) select("encrypt");
}

start();
