// Tests for the extension scripts. Run with: node --test tests/extension.test.js
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const read = (file) => fs.readFileSync(path.join(__dirname, "..", "extension", file), "utf8");
const settle = () => new Promise((resolve) => setImmediate(resolve));
const reply = (body, ok = true) => async () => ({ ok, json: async () => body });
const offline = async () => { throw new TypeError("Failed to fetch"); };

// Loads background.js, with shared.js behind importScripts, against a fake chrome and fetch.
function loadWorker(fetchImpl) {
  const sent = [];
  const badge = {};
  let listener;
  const context = vm.createContext({
    URL, AbortSignal,
    console: { warn() {} },
    fetch: (url, options) => {
      sent.push({ url, body: JSON.parse(options.body) });
      return fetchImpl(url, options);
    },
    chrome: {
      runtime: { onMessage: { addListener: (fn) => { listener = fn; } } },
      action: {
        setBadgeText: ({ text }) => { badge.text = text; },
        setBadgeBackgroundColor() {},
        setTitle: ({ title }) => { badge.title = title; }
      }
    }
  });
  context.importScripts = (file) => vm.runInContext(read(file), context);
  vm.runInContext(read("background.js"), context);

  const scan = (url) => new Promise((resolve) => {
    listener({ action: "scanCurrentPage", url }, { tab: { id: 1 } }, resolve);
  });
  return { scan, sent, badge };
}

const failures = {
  "unreachable backend": [offline, "offline"],
  "HTTP error": [reply({ detail: "bad" }, false), "rejected"],
  "body that is not JSON": [async () => ({ ok: true, json: async () => { throw new SyntaxError(); } }), "rejected"],
  "body without a verdict": [reply({}), "rejected"]
};

for (const [name, [fetchImpl, cause]] of Object.entries(failures)) {
  test(`${name} is UNKNOWN, never SAFE`, async () => {
    const worker = loadWorker(fetchImpl);
    const result = await worker.scan("https://example.com/");
    assert.strictEqual(result.verdict, "UNKNOWN");
    assert.strictEqual(result.risk_score, null);
    assert.strictEqual(result.cause, cause);
    assert.strictEqual(worker.badge.text, "?");
    assert.match(worker.badge.title, /not checked/);
  });
}

test("a real verdict passes through and clears the badge", async () => {
  const worker = loadWorker(reply({ verdict: "SAFE", risk_score: 0 }));
  const result = await worker.scan("https://example.com/");
  assert.strictEqual(result.verdict, "SAFE");
  assert.strictEqual(worker.badge.text, "");
});

test("fragments and credentials are not sent; the @ signal is kept", async () => {
  const worker = loadWorker(reply({ verdict: "SAFE", risk_score: 0 }));
  await worker.scan("https://alice:hunter2@example.com/p?q=1#access_token=abc");
  assert.strictEqual(worker.sent[0].body.url, "https://redacted@example.com/p?q=1");
  await worker.scan("https://example.com/p#frag");
  assert.strictEqual(worker.sent[1].body.url, "https://example.com/p");
});

test("the default backend is loopback", async () => {
  const worker = loadWorker(offline);
  await worker.scan("https://example.com/");
  assert.strictEqual(new URL(worker.sent[0].url).hostname, "localhost");
});

test("non-web addresses are not sent", async () => {
  const worker = loadWorker(offline);
  for (const url of ["file:///C:/secret.txt", "chrome://extensions", "about:blank", "http://[abc"]) {
    const result = await worker.scan(url);
    assert.strictEqual(result.cause, "unsupported");
  }
  assert.strictEqual(worker.sent.length, 0);
});

// Runs content.js against a fake page. answer() supplies the worker's reply for each message.
function pageFor(answer, { href = "https://example.com/", historyLength = 2, body = {} } = {}) {
  const sent = [];
  const attached = [];
  const moves = [];
  let tick;
  const element = () => ({
    style: { setProperty(name, value) { this[name] = value; } },
    children: [], listeners: {}, textContent: "", removed: false,
    setAttribute() {},
    append(...nodes) { this.children.push(...nodes); },
    addEventListener(name, fn) { this.listeners[name] = fn; },
    attachShadow() { return (this.shadow = element()); },
    replaceWith(next) { attached[attached.length - 1].shadow.children[1] = next; },
    remove() { this.removed = true; }
  });
  const location = { href, replace: (to) => moves.push(to) };
  vm.runInNewContext(read("content.js"), {
    window: { location, addEventListener() {}, history: { length: historyLength, back: () => moves.push("back") } },
    setInterval: (fn) => { tick = fn; return 1; },
    clearInterval() {},
    chrome: { runtime: { sendMessage: (message, callback) => { sent.push(message.url); callback(answer(message.url)); } } },
    document: { createElement: element, createElementNS: element, body, documentElement: { append: (node) => attached.push(node) } }
  });
  const banners = () => attached.filter((host) => !host.removed);
  const find = (node, test) => test(node) ? node : node.children.map((child) => find(child, test)).find(Boolean);
  const inBanner = (test) => find(banners()[0].shadow.children[1], test);
  const text = () => {
    const words = (node) => [node.textContent, ...(node.children || []).map(words)].join(" ");
    return words(banners()[0].shadow.children[1]);
  };
  const press = (label) => inBanner((node) => node.textContent === label).listeners.click();
  const goTo = (next) => { location.href = next; tick(); };
  return { sent, banners, text, press, goTo, moves };
}

const malicious = {
  verdict: "MALICIOUS", risk_score: 90, warn: true, hostname: "bad.example",
  matches: [{ points: 10, detail: "No encryption." }, { points: 60, detail: "Lookalike letters." }]
};

test("the warning bar follows the verdict and the warn flag", () => {
  const count = (response) => pageFor(() => response).banners().length;
  assert.strictEqual(count(malicious), 1);
  assert.strictEqual(count({ verdict: "SUSPICIOUS", risk_score: 40, warn: true }), 1);
  assert.strictEqual(count({ verdict: "SUSPICIOUS", risk_score: 40, warn: false }), 0);
  assert.strictEqual(count({ verdict: "UNKNOWN", risk_score: null, cause: "offline" }), 0);
  assert.strictEqual(count(undefined), 0);
});

test("the warning bar gives the host, the strongest reason and the score", () => {
  const words = pageFor(() => malicious).text();
  assert.match(words, /bad\.example/);
  assert.match(words, /Lookalike letters\./);
  assert.doesNotMatch(words, /No encryption/);
  assert.match(words, /Risk score 90 of 100/);
});

test("go back uses history, or leaves for a blank page when there is none", () => {
  const withHistory = pageFor(() => malicious);
  withHistory.press("Go back");
  assert.deepStrictEqual(withHistory.moves, ["back"]);
  const firstPage = pageFor(() => malicious, { historyLength: 1 });
  firstPage.press("Go back");
  assert.deepStrictEqual(firstPage.moves, ["about:blank"]);
});

test("a single-page move is scored again, and the bar follows the answer", () => {
  const page = pageFor((url) => url.endsWith("/login") ? malicious : { verdict: "SAFE", risk_score: 0, warn: false });
  page.goTo("https://example.com/#section");
  assert.strictEqual(page.sent.length, 1);
  page.goTo("https://example.com/login");
  assert.strictEqual(page.banners().length, 1);
  page.goTo("https://example.com/home");
  assert.strictEqual(page.banners().length, 0);
  assert.strictEqual(page.sent.length, 3);
});

test("a dismissed host stays dismissed while the page stays open", () => {
  const page = pageFor(() => malicious);
  page.press("Dismiss");
  assert.strictEqual(page.banners().length, 0);
  page.goTo("https://example.com/again");
  assert.strictEqual(page.banners().length, 0);
});

// Runs popup.js with shared.js and returns the elements it wrote to.
async function popupFor(tabUrl, fetchImpl) {
  const elements = {};
  const element = () => ({
    textContent: "", className: "", hidden: false, style: {}, dataset: {}, listeners: {}, children: [],
    addEventListener(name, fn) { this.listeners[name] = fn; },
    replaceChildren(...nodes) { this.children = nodes; },
    append(...nodes) { this.children.push(...nodes); }
  });
  const context = vm.createContext({
    URL, AbortSignal,
    fetch: fetchImpl,
    chrome: {
      tabs: { query: (query, callback) => callback([{ id: 1, url: tabUrl }]) },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} }
    },
    document: {
      body: element(),
      getElementById: (id) => (elements[id] ||= element()),
      createElement: element,
      addEventListener: (name, fn) => fn()
    }
  });
  vm.runInContext(read("shared.js"), context);
  vm.runInContext(read("popup/popup.js"), context);
  for (let i = 0; i < 4; i += 1) await settle();
  return elements;
}

test("popup shows the not-checked states without a score", async () => {
  const cases = [
    ["https://example.com/", offline, "OFFLINE", true],
    ["https://example.com/", reply({ detail: "bad" }, false), "NOT CHECKED", false],
    ["chrome://extensions", offline, "NOT CHECKED", false]
  ];
  for (const [url, fetchImpl, badge, command] of cases) {
    const elements = await popupFor(url, fetchImpl);
    assert.strictEqual(elements["status-badge"].textContent, badge);
    assert.strictEqual(elements["status-badge"].className, "badge idle");
    assert.strictEqual(elements["score-val"], undefined);
    assert.strictEqual(elements["command-block"].hidden, !command);
  }
});

test("popup shows the host, the score and the points for each rule", async () => {
  const elements = await popupFor("https://bad.example/login", reply({
    verdict: "MALICIOUS", risk_score: 90, hostname: "bad.example", domain: "bad.example",
    matches: [{ points: 60, title: "Lookalike characters", detail: "d" }, { points: 30, title: "Sign-in words", detail: "d" }]
  }));
  assert.strictEqual(elements.host.textContent, "bad.example");
  assert.strictEqual(elements["score-val"].textContent, "90");
  assert.strictEqual(elements["status-badge"].textContent, "HIGH RISK");
  assert.deepStrictEqual(elements["reasons-list"].children.map((item) => item.children[0].textContent), ["+60", "+30"]);
});

test("check again asks the backend again", async () => {
  let calls = 0;
  const elements = await popupFor("https://example.com/", async () => {
    calls += 1;
    if (calls === 1) throw new TypeError("Failed to fetch");
    return { ok: true, json: async () => ({ verdict: "SAFE", risk_score: 0, matches: [] }) };
  });
  assert.strictEqual(elements["status-badge"].textContent, "OFFLINE");
  await elements.rescan.listeners.click();
  assert.strictEqual(calls, 2);
  assert.strictEqual(elements["status-badge"].textContent, "LOW RISK");
});
