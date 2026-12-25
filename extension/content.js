/**
 * Vanguard content script
 * Sends the address of the page for scoring, again whenever a single-page site moves to another
 * address, and draws a warning bar when the answer asks for one (a score of 60 or more, or
 * lookalike letters). An UNKNOWN verdict (not checked) draws nothing in the page; the service
 * worker marks the toolbar icon with "?" instead.
 */

(() => {
  const POLL_MS = 500;
  const SVG = "http://www.w3.org/2000/svg";
  const GATE = [
    ["pl", "M224.4 658.2L379.8 569.1L379.8 365.7L535.4 275.6L548.6 262.2L548.6 80.1L529.8 82.2L211.1 266.4L211.1 658.9Z"],
    ["pr", "M1224.9 657.6L1224.9 266.8L907.5 84.4L886 81.4L886 268.6L1054.7 366.5L1054.7 570.1L1205.7 656.1Z"],
    ["pc", "M1004 402.2L861.6 318.1L717 400.6L573.8 318.7L429.4 401.7L718 568.7Z"]
  ];
  const STYLE = `
    .bar {
      box-sizing: border-box; display: flex; flex-wrap: wrap; align-items: center; gap: 14px 22px;
      padding: 14px 22px; background: #161616; color: #e3e2df; border-bottom: 6px solid #b3262e;
      box-shadow: 0 8px 24px rgba(0, 0, 0, .35);
      font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; text-align: left;
    }
    svg { flex: none; width: 72px; overflow: visible; fill: #e5585f; }
    .pl { transform: translate(167px, 0); }
    .pr { transform: translate(-167px, 0); }
    .pc { transform: translate(0, -70px); }
    .text { flex: 1 1 320px; min-width: 0; overflow-wrap: anywhere; }
    strong { display: block; font-size: 17px; color: #ff8a8e; }
    .host { display: block; font: 15px/1.5 ui-monospace, Consolas, monospace; color: #fff; }
    p { margin: 2px 0 0; }
    .actions { display: flex; gap: 10px; }
    button {
      min-height: 44px; padding: 0 22px; border: 2px solid #e3e2df; border-radius: 0;
      font: 600 14px system-ui, -apple-system, "Segoe UI", sans-serif; cursor: pointer;
    }
    .back { background: #e3e2df; color: #161616; }
    .dismiss { background: transparent; color: #e3e2df; }
    button:focus-visible { outline: 3px solid #fff; outline-offset: 3px; }
    @media (prefers-reduced-motion: no-preference) {
      @keyframes left { from { transform: translate(-60px, 0); } }
      @keyframes right { from { transform: translate(60px, 0); } }
      @keyframes core { from { transform: translate(0, 90px); } }
      .pl { animation: left .7s cubic-bezier(.2, .9, .25, 1.15) .25s backwards; }
      .pr { animation: right .7s cubic-bezier(.2, .9, .25, 1.15) .25s backwards; }
      .pc { animation: core .7s cubic-bezier(.2, .9, .25, 1.15) .35s backwards; }
    }
  `;

  let checked = "";
  let banner = null;
  const dismissed = new Set();

  const moving = () => !window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const address = () => window.location.href.split("#")[0];

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  }

  function gate() {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "80 40 1276 660");
    svg.setAttribute("aria-hidden", "true");
    for (const [name, outline] of GATE) {
      const path = document.createElementNS(SVG, "path");
      path.setAttribute("class", name);
      path.setAttribute("d", outline);
      svg.append(path);
    }
    return svg;
  }

  function hideBanner() {
    if (!banner) return;
    const { host, bar } = banner;
    banner = null;
    if (!bar.animate || !moving()) {
      host.remove();
      return;
    }
    bar.animate(
      [{ transform: "none" }, { transform: "translateY(-110%)" }],
      { duration: 260, easing: "cubic-bezier(.5, 0, .9, .4)", fill: "forwards" }
    ).finished.then(() => host.remove());
  }

  function goBack() {
    if (window.history.length > 1) window.history.back();
    else window.location.replace("about:blank");
  }

  function showBanner(threat) {
    const strongest = [...(threat.matches || [])].sort((a, b) => b.points - a.points)[0];
    const reason = strongest?.detail || threat.reasons?.[0] || "";
    const phishing = threat.verdict === "MALICIOUS";

    const text = element("div", "text");
    text.append(
      element("strong", "", phishing
        ? "Vanguard: this address looks like phishing"
        : "Vanguard: this name can be mistaken for another"),
      element("span", "host", threat.hostname),
      element("p", "reason", reason),
      element("p", "advice", `Risk score ${Number(threat.risk_score)} of 100. ${phishing
        ? "Don't enter passwords or card details here."
        : "Check the address before you type anything in."}`)
    );

    const back = element("button", "back", "Go back");
    back.type = "button";
    back.addEventListener("click", goBack);
    const dismiss = element("button", "dismiss", "Dismiss");
    dismiss.type = "button";
    dismiss.addEventListener("click", () => {
      dismissed.add(threat.hostname);
      hideBanner();
    });
    const actions = element("div", "actions");
    actions.append(back, dismiss);

    const bar = element("div", "bar");
    bar.setAttribute("role", "alert");
    bar.append(gate(), text, actions);

    // Another warning on the same page replaces the words without sliding in again.
    if (banner) {
      banner.bar.replaceWith(bar);
      banner.bar = bar;
      return;
    }
    const host = element("div");
    host.id = "vanguard-warning-banner";
    // Set one property at a time: a page's Content-Security-Policy blocks a whole style string.
    for (const [name, value] of [["all", "initial"], ["position", "fixed"], ["top", "0"], ["left", "0"], ["right", "0"], ["z-index", "2147483647"]]) {
      host.style.setProperty(name, value, "important");
    }
    const shadow = host.attachShadow({ mode: "open" });
    shadow.append(element("style", "", STYLE), bar);
    document.documentElement.append(host);
    banner = { host, bar };
    if (bar.animate && moving()) {
      bar.animate(
        [{ transform: "translateY(-110%)" }, { transform: "none" }],
        { duration: 460, easing: "cubic-bezier(.16, 1, .3, 1)" }
      );
    }
  }

  function check() {
    const url = address();
    if (url === checked || !document.body) return;
    checked = url;
    try {
      chrome.runtime.sendMessage({ action: "scanCurrentPage", url }, (response) => {
        void chrome.runtime.lastError;
        if (url !== checked) return; // The page has moved on; a newer answer is coming.
        const warn = response && (response.verdict === "MALICIOUS" || response.warn === true);
        if (warn && !dismissed.has(response.hostname)) showBanner(response);
        else hideBanner();
      });
    } catch {
      clearInterval(timer); // The extension was reloaded; this copy can no longer reach it.
    }
  }

  // A content script cannot hook the page's history calls, so it watches the address.
  const timer = setInterval(check, POLL_MS);
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    checked = "";
    check();
  });
  check();
})();
