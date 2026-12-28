// The project page. Samples show saved output from samples.js; typed addresses are scored by
// detector.py in the browser (engine.js, worker.js).
(() => {
  const $ = (id) => document.getElementById(id);
  const samples = window.VANGUARD_SAMPLES || [];
  const engine = window.VanguardEngine;

  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const narrow = window.matchMedia("(max-width: 860px)");
  const canWatch = "IntersectionObserver" in window;

  const result = $("result");
  const list = $("specimens");
  const form = $("check");
  const input = $("url");
  const body = $("r-body");

  const MAX_LENGTH = 8192;
  const STATE = { SAFE: "safe", SUSPICIOUS: "suspicious", MALICIOUS: "malicious" };
  const STAGES = {
    runtime: "Downloading the Python runtime (about 6 MB, first check only).",
    detector: "Loading detector.py.",
    ready: "Scoring."
  };

  const make = (tag, className, text) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  };

  // ---- the address, cut into parts ----

  const clip = (text, length) => (text.length > length ? `${text.slice(0, length - 1)}…` : text);

  // Text with the lookalike characters and brand names marked
  function marked(text, swapped, brands) {
    const chars = [...text];
    const kinds = chars.map((_, i) => (swapped.has(i) ? "swap" : ""));
    const lower = chars.map((c) => c.toLowerCase()).join("");
    brands.forEach((brand) => {
      for (let at = lower.indexOf(brand); at >= 0; at = lower.indexOf(brand, at + 1)) {
        for (let i = at; i < at + brand.length; i += 1) kinds[i] = kinds[i] || "brand-hit";
      }
    });
    const nodes = [];
    for (let i = 0; i < chars.length;) {
      let end = i + 1;
      while (end < chars.length && kinds[end] === kinds[i] && kinds[i] !== "swap") end += 1;
      const run = chars.slice(i, end).join("");
      nodes.push(kinds[i] ? make("mark", kinds[i], run) : document.createTextNode(run));
      i = end;
    }
    return nodes;
  }

  function segment(key, caption, content) {
    const box = make("span", `seg seg-${key}`);
    box.dataset.key = key;
    const text = make("span", "seg-text");
    text.append(...content);
    box.append(text, make("span", "seg-name", caption));
    return box;
  }

  function hostSegment(key, caption, labels, data, isLast) {
    const content = [];
    const raw = [];
    labels.forEach(({ label, index }, i) => {
      const swapped = new Set(
        data.homoglyph_analysis.swaps.filter((s) => s.label === index).map((s) => s.index)
      );
      content.push(...marked(label.text, swapped, data.features.brand_mentions));
      if (i < labels.length - 1 || !isLast) content.push(make("span", "dot-sep", "."));
      if (label.raw.toLowerCase().startsWith("xn--")) raw.push(label.raw);
    });
    const box = segment(key, caption, content);
    if (raw.length) box.append(make("span", "seg-raw", clip(raw.join(", "), 40)));
    return box;
  }

  function dissect(data) {
    const parts = data.parts;
    const row = [];
    row.push(segment("scheme", parts.scheme_assumed ? "assumed" : "scheme", [`${parts.scheme}://`]));
    if (parts.userinfo !== null) row.push(segment("userinfo", "username", [`${clip(parts.userinfo, 60)}@`]));

    const labels = parts.labels.map((label, index) => ({ label, index }));
    const of = (role) => labels.filter(({ label }) => label.role === role);
    if (data.features.is_ip_host) {
      const host = data.hostname.includes(":") ? `[${data.hostname}]` : data.hostname;
      row.push(segment("ip", "IP address", [host]));
    } else {
      const sub = of("subdomain");
      if (sub.length) row.push(hostSegment("subdomain", "subdomain", sub, data, false));
      const group = make("span", "reg");
      const suffix = of("suffix");
      group.append(hostSegment("domain", "domain", of("domain"), data, !suffix.length));
      if (suffix.length) group.append(hostSegment("suffix", "ending", suffix, data, true));
      group.append(make("span", "reg-name", "the site you would reach"));
      row.push(group);
    }

    if (parts.port !== null) row.push(segment("port", "port", [`:${parts.port}`]));
    if (parts.path.length > 1) row.push(segment("path", "path", [clip(parts.path, 90)]));
    if (parts.query) row.push(segment("query", "query", [`?${clip(parts.query, 60)}`]));
    if (parts.fragment) row.push(segment("fragment", "fragment", [`#${clip(parts.fragment, 30)}`]));
    $("r-dissect").replaceChildren(...row);
    badge(data);
  }

  // Put each matched rule's points on the piece of the address it looked at
  function badge(data) {
    const host = $("r-dissect");
    const find = (...keys) => keys.map((key) => host.querySelector(`.seg-${key}`)).filter(Boolean);
    const holding = (selector) => [...host.querySelectorAll(".seg")].filter((s) => s.querySelector(selector));
    data.matches.forEach((match) => {
      let targets;
      if (match.rule === "lookalike") targets = holding(".swap");
      else if (match.rule === "brand") targets = holding(".brand-hit");
      else if (match.part === "path") targets = find("path", "query");
      else targets = find(match.part);
      if (!targets.length) targets = find("ip", "domain");
      targets.forEach((target) => target.classList.add("hit"));
      if (targets[0]) targets[0].append(make("span", "seg-points", `+${match.points}`));
    });
  }

  // Start with the pieces run together, then let them part
  function splitApart() {
    const segments = [...$("r-dissect").querySelectorAll(".seg")];
    if (calm || !segments.length || !segments[0].animate) return;
    const start = $("r-dissect").getBoundingClientRect();
    const joined = [];
    let x = 0;
    segments.forEach((box) => {
      const at = box.querySelector(".seg-text").getBoundingClientRect();
      joined.push([start.left + x - at.left, start.top - at.top]);
      x += at.width;
    });
    segments.forEach((box, i) => {
      box.animate(
        [{ transform: `translate(${joined[i][0]}px, ${joined[i][1]}px)` }, { transform: "none" }],
        { duration: 620, delay: 180, easing: "cubic-bezier(.16, 1, .3, 1)", fill: "backwards" }
      );
      box.querySelectorAll(".seg-name, .seg-points, .seg-raw").forEach((extra) => {
        extra.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300, delay: 560, fill: "backwards" });
      });
    });
  }

  function swapTiles(data) {
    const tiles = data.homoglyph_analysis.swaps.slice(0, 8).map((swap, i) => {
      const li = make("li", "tile");
      const card = make("span", "card");
      card.setAttribute("aria-hidden", "true");
      card.style.setProperty("--i", i);
      card.append(make("span", "face front", swap.char), make("span", "face back", swap.codepoint));
      const name = swap.name.charAt(0) + swap.name.slice(1).toLowerCase();
      const words = make("span", "tile-words");
      words.append(
        make("b", "", `${swap.char} is ${swap.codepoint}`),
        ` ${name}${swap.looks_like ? `, read as “${swap.looks_like}”` : ""}`
      );
      li.append(card, words);
      return li;
    });
    $("r-swaps").replaceChildren(...tiles);
    $("r-swaps").hidden = !tiles.length;
  }

  function reasonList(data) {
    const items = data.matches.map((match) => {
      const li = make("li");
      const words = make("span");
      words.append(make("b", "", match.title), ` ${match.detail}`);
      li.append(make("span", "pts", `+${match.points}`), words);
      return li;
    });
    if (!items.length) {
      items.push(make("li", "none", "No rule matched. That only means none of the ten rules applies, not that the site is safe."));
    }
    $("r-reasons").replaceChildren(...items);
  }

  // ---- score, verdict and the gate ----

  let shownScore = 0;
  let counter = 0;

  function countTo(score) {
    cancelAnimationFrame(counter);
    const from = shownScore;
    shownScore = score;
    if (calm) {
      $("r-score").textContent = score;
      return;
    }
    const began = performance.now();
    const step = (now) => {
      const done = Math.min(1, (now - began) / 520);
      $("r-score").textContent = Math.round(from + (score - from) * (1 - (1 - done) ** 3));
      if (done < 1) counter = requestAnimationFrame(step);
    };
    counter = requestAnimationFrame(step);
  }

  function verdict(state, words) {
    $("gate").dataset.state = state;
    result.dataset.state = state;
    $("r-verdict").textContent = words;
  }

  // ---- showing a result ----

  let view = null;
  let run = 0;

  function fill(data, source, note, rescore) {
    $("r-status").hidden = true;
    body.hidden = false;
    countTo(data.risk_score);
    $("r-fill").style.width = `${data.risk_score}%`;
    verdict(STATE[data.verdict], data.verdict.toLowerCase());
    $("r-source").textContent = source;
    dissect(data);
    swapTiles(data);
    reasonList(data);
    $("r-note").textContent = note || "";
    $("r-rescore").hidden = !rescore;
    $("r-rescore").dataset.url = rescore || "";
  }

  async function leave() {
    // A panel that has just moved has nothing to take leave of where it now stands.
    const fresh = moved;
    moved = false;
    if (fresh || calm || body.hidden || !body.animate || !result.offsetParent) return;
    const exit = body.animate(
      [{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translate(-18px, 6px) skewX(-4deg)" }],
      { duration: 150, easing: "ease-in", fill: "forwards" }
    );
    await exit.finished.catch(() => {});
    exit.cancel();
  }

  function enter() {
    if (calm || !body.animate) return;
    body.animate(
      [{ opacity: 0, transform: "translate(18px, -6px) skewX(4deg)" }, { opacity: 1, transform: "none" }],
      { duration: 260, easing: "cubic-bezier(.16, 1, .3, 1)" }
    );
    splitApart();
  }

  async function show(data, { source, note = "", rescore = "", speak = true }) {
    const mine = ++run;
    view = { data, source, note, rescore };
    await leave();
    if (mine !== run) return;
    fill(data, source, note, rescore);
    enter();
    if (speak) {
      const why = data.matches.map((m) => `${m.title}, ${m.points} points`).join(". ") || "No rule matched";
      $("r-announce").textContent =
        `${data.hostname}: score ${data.risk_score} out of 100, ${data.verdict.toLowerCase()}. ${why}.`;
    }
  }

  // On a narrow screen the result sits directly under whatever asked for it
  let anchor = null;
  let moved = false;

  function place(next) {
    anchor = next;
    const home = !narrow.matches || !anchor ? $("result-slot") : anchor;
    if (result.parentElement === home) return;
    home.append(result);
    moved = true;
  }

  const spot = (from) => (narrow.matches ? from : $("result-slot"));

  function reveal(top) {
    // Beside the input the panel may already be stuck in view, so measure the panel itself.
    const box = (narrow.matches ? top : result).getBoundingClientRect();
    const target = result.querySelector(".result-head").getBoundingClientRect();
    if (box.top >= 0 && target.bottom <= window.innerHeight) return;
    window.scrollBy({ top: box.top - 12, behavior: calm ? "auto" : "smooth" });
  }

  function pressed(button) {
    list.querySelectorAll(":scope > li > button").forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
  }

  function showSample(index, speak) {
    const { result: data, note } = samples[index];
    show(data, { source: "Saved output of detector.py for this sample.", note, rescore: data.url, speak });
  }

  // ---- scoring a typed address ----

  function waiting(text, state, retry) {
    body.hidden = true;
    $("r-status").hidden = false;
    $("r-status-text").textContent = text;
    $("r-retry").hidden = !retry;
    cancelAnimationFrame(counter);
    shownScore = 0;
    $("r-score").textContent = "--";
    $("r-fill").style.width = "0";
    $("r-source").textContent = "";
    $("r-announce").textContent = "";
    verdict(state, state === "loading" ? "checking" : "not checked");
  }

  let asked = "";

  function complain(text) {
    $("form-error").textContent = text;
    input.setAttribute("aria-invalid", text ? "true" : "false");
  }

  async function check(url, from) {
    const text = url.trim();
    complain("");
    if (!text) return complain("Type or paste a web address first.");
    if (text.length > MAX_LENGTH) return complain(`That is longer than ${MAX_LENGTH} characters.`);
    asked = text;
    const mine = ++run;
    pressed(null);
    place(from);
    const before = view;

    if (!engine.ready && !navigator.onLine) {
      waiting("You're offline, and the Python runtime hasn't been downloaded yet. The samples still work.", "failed", true);
      return reveal(spot(from));
    }
    if (!engine.ready) waiting(STAGES.runtime, "loading", false);
    reveal(spot(from));

    let answer;
    try {
      answer = await engine.score(text);
    } catch (error) {
      if (mine === run) {
        waiting(`The check couldn't run. ${error.message} The samples still work.`, "failed", true);
        view = before;
      }
      return undefined;
    }
    if (mine !== run) return undefined;
    if (answer.invalid) {
      complain(`detector.py can't read that as a web address: ${answer.invalid}.`);
      if (before) fill(before.data, before.source, before.note, before.rescore);
      else waiting("Nothing checked yet.", "idle", false);
      return undefined;
    }
    await show(answer.result, { source: "Scored just now in your browser by detector.py." });
    return reveal(spot(from));
  }

  engine.onStage((stage) => {
    if (result.dataset.state === "loading" && STAGES[stage]) $("r-status-text").textContent = STAGES[stage];
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    check(input.value, $("typed-slot"));
  });
  input.addEventListener("input", () => {
    complain("");
    engine.warm();
  });
  $("r-retry").addEventListener("click", () => check(asked, anchor || $("typed-slot")));
  $("r-rescore").addEventListener("click", () => {
    const url = $("r-rescore").dataset.url;
    const from = anchor;
    const button = from && from.querySelector("button");
    check(url, from).then(() => button && pressed(button));
  });

  // ---- samples ----

  samples.forEach((sample, i) => {
    const li = make("li");
    const button = make("button");
    button.type = "button";
    button.setAttribute("aria-pressed", "false");
    const chip = make("span", `chip ${STATE[sample.result.verdict]}`);
    chip.append(make("span", "", String(sample.result.risk_score)), make("span", "sr", ` out of 100, ${sample.result.verdict.toLowerCase()}`));
    button.append(make("span", "label", sample.label), make("code", "", sample.result.url), chip);
    button.addEventListener("click", () => {
      complain("");
      pressed(button);
      place(li);
      showSample(i, true);
      reveal(spot(li));
    });
    li.append(button);
    list.append(li);
  });

  // Both need this script, so they stay hidden until it runs.
  $("samples").hidden = $("result-slot").hidden = false;

  if (samples.length) {
    // Settle the open mark first, so the first verdict is seen closing on it.
    $("gate").getBoundingClientRect();
    fill(samples[0].result, "Saved output of detector.py for this sample.", samples[0].note, samples[0].result.url);
    view = { data: samples[0].result, source: "Saved output of detector.py for this sample.", note: samples[0].note, rescore: samples[0].result.url };
    if (!narrow.matches) {
      const first = list.querySelector("button");
      pressed(first);
      anchor = first.parentElement;
      splitApart();
    }
  }
  narrow.addEventListener("change", () => place(anchor));

  // ---- "Try it" in the rules table ----

  document.querySelectorAll(".try").forEach((button) => {
    button.addEventListener("click", () => {
      input.value = button.dataset.url;
      input.focus({ preventScroll: true });
      form.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" });
      check(button.dataset.url, $("typed-slot"));
    });
  });

  // ---- menu on narrow screens ----

  const menu = $("menu");
  const nav = $("nav");
  menu.hidden = false;
  document.body.classList.add("has-menu");

  function setMenu(open) {
    menu.setAttribute("aria-expanded", String(open));
    menu.textContent = open ? "Close" : "Menu";
    nav.classList.toggle("open", open);
  }
  menu.addEventListener("click", () => setMenu(menu.getAttribute("aria-expanded") !== "true"));
  nav.addEventListener("click", (event) => event.target.closest("a") && setMenu(false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
      setMenu(false);
      menu.focus();
    }
  });

  // ---- copy buttons ----

  document.querySelectorAll(".copy").forEach((button) => {
    button.addEventListener("click", async () => {
      const code = button.parentElement.querySelector("code");
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = "Copied";
        $("copy-announce").textContent = "Copied to the clipboard.";
      } catch {
        window.getSelection().selectAllChildren(code);
        button.textContent = "Selected";
        $("copy-announce").textContent = "Selected. Copy it with your keyboard.";
      }
      setTimeout(() => { button.textContent = "Copy"; }, 1600);
    });
  });

  // ---- sections arrive as they are scrolled to ----

  function whenSeen(element, then) {
    const watcher = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        watcher.disconnect();
        then();
      }
    }, { threshold: 0.1 });
    watcher.observe(element);
  }

  if (!calm && canWatch) {
    const targets = document.querySelectorAll(
      ".block h2, .block .lede, .flow li, .shot-row figure, .rules h2, .rules .lede, .rules tbody tr, .thresholds, .limits div, .setup-grid > div"
    );
    targets.forEach((element) => {
      // Only hide what is still below the screen, so nothing visible blinks out.
      if (element.getBoundingClientRect().top < window.innerHeight) return;
      if (element.matches("li, figure, .limits div, .setup-grid > div")) {
        element.style.setProperty("--i", [...element.parentElement.children].indexOf(element) % 3);
      }
      element.classList.add("v-wait");
      whenSeen(element, () => element.classList.replace("v-wait", "v-in"));
    });
    const path = document.querySelector(".path");
    whenSeen(path, () => path.classList.add("run"));
  }
})();
