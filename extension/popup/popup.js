const $ = (id) => document.getElementById(id);

const CHECKED = {
  SAFE: { tone: "safe", badge: "LOW RISK" },
  SUSPICIOUS: { tone: "suspicious", badge: "CAUTION" },
  MALICIOUS: { tone: "malicious", badge: "HIGH RISK" }
};

const UNCHECKED = {
  none: {
    badge: "NOT CHECKED",
    title: "This tab has no address to check.",
    detail: "There is nothing to score here."
  },
  unsupported: {
    badge: "NOT CHECKED",
    title: "This tab has no web address to check.",
    detail: "Only http and https pages are scored."
  },
  offline: {
    badge: "OFFLINE",
    title: "Backend offline. Page not checked.",
    detail: "Vanguard scores addresses with a small service on this computer, and nothing answered on localhost:8000.",
    command: true,
    retry: true
  },
  rejected: {
    badge: "NOT CHECKED",
    title: "Page not checked.",
    detail: "The backend answered without a score for this address.",
    retry: true
  }
};

const moving = () => typeof matchMedia === "function" && !matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Fades out what is on screen before it is replaced. Resolves at once with reduced motion. */
function leave(elements) {
  if (!moving()) return Promise.resolve();
  const exits = elements
    .filter((element) => !element.hidden && element.animate)
    .map((element) => element.animate(
      [{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translateX(18px) skewX(-6deg)" }],
      { duration: 170, easing: "ease-in", fill: "forwards" }
    ));
  return Promise.all(exits.map((exit) => exit.finished)).then(() => exits.forEach((exit) => exit.cancel()));
}

function setState(state, badge) {
  document.body.dataset.state = state;
  $("gate").dataset.state = state;
  $("status-badge").textContent = badge;
  $("status-badge").className = `badge ${state}`;
}

function showHost(url) {
  let host = "No web address";
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") host = parsed.hostname;
  } catch {
    // Not an address; the placeholder stands.
  }
  $("host").textContent = host;
  $("domain").hidden = true;
}

function showChecking() {
  setState("loading", "CHECKING");
  $("verdict-label").textContent = "Checking this tab";
  $("score-block").hidden = true;
  $("details").hidden = true;
  $("problem").hidden = true;
  $("actions").hidden = true;
}

function showUnchecked(cause) {
  const state = UNCHECKED[cause];
  setState("failed", state.badge);
  $("status-badge").className = "badge idle";
  $("verdict-label").textContent = state.title;
  $("score-block").hidden = true;
  $("details").hidden = true;
  $("problem").hidden = false;
  $("problem-detail").textContent = state.detail;
  $("command-block").hidden = !state.command;
  $("copy").textContent = "Copy command";
  $("actions").hidden = !state.retry;
}

function reasonItem(match, order) {
  const item = document.createElement("li");
  item.style.animationDelay = `${120 + order * 70}ms`;
  const points = document.createElement("span");
  points.className = "points";
  points.textContent = match.points === undefined ? "" : `+${match.points}`;
  const text = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = match.title;
  const detail = document.createElement("p");
  detail.textContent = match.detail || "";
  text.append(title, detail);
  item.append(points, text);
  return item;
}

function showResult(data) {
  const { tone, badge } = CHECKED[data.verdict];
  setState(tone, badge);
  if (data.hostname) $("host").textContent = data.hostname;
  $("domain").hidden = !data.domain || data.domain === data.hostname;
  $("domain").textContent = $("domain").hidden ? "" : `The site you would reach is under ${data.domain}`;

  $("score-val").textContent = `${data.risk_score}`;
  $("score-block").hidden = false;
  $("verdict-label").textContent = data.verdict.toLowerCase();

  const matches = data.matches || (data.reasons || []).map((reason) => ({ title: reason }));
  const sum = matches.reduce((total, match) => total + (match.points || 0), 0);
  $("reasons-list").replaceChildren(...matches.map(reasonItem));
  let note = "";
  if (!matches.length) note = "None of the URL rules matched. This does not prove the page is safe.";
  else if (sum > data.risk_score) note = `The points add up to ${sum}. The score stops at 100.`;
  $("reasons-note").textContent = note;
  $("reasons-note").hidden = !note;

  $("details").hidden = false;
  $("problem").hidden = true;
  $("actions").hidden = false;
}

function activeTab() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => resolve(tabs && tabs[0]));
  });
}

async function check() {
  const tab = await activeTab();
  if (!tab || !tab.url) {
    $("host").textContent = "No web address";
    showUnchecked("none");
    return;
  }
  showHost(tab.url);
  showChecking();
  const data = await scanUrl(tab.url);
  setCheckedBadge(tab.id, data);
  if (data.verdict === "UNKNOWN") {
    showUnchecked(data.cause);
    return;
  }
  showResult(data);
  $("checked-at").textContent = `Checked at ${new Date().toLocaleTimeString()}`;
}

document.addEventListener("DOMContentLoaded", () => {
  $("rescan").addEventListener("click", async () => {
    $("rescan").disabled = true;
    $("checked-at").textContent = "";
    await leave([$("details"), $("problem")]);
    await check();
    $("rescan").disabled = false;
  });
  $("copy").addEventListener("click", () => {
    navigator.clipboard.writeText($("command").textContent).then(
      () => { $("copy").textContent = "Copied"; },
      () => { $("copy").textContent = "Select the line above to copy"; }
    );
  });
  check();
});
