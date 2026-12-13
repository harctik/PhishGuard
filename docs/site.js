// Shows saved detector outputs from samples.js. Nothing is scanned in the browser.
(() => {
  const samples = window.VANGUARD_SAMPLES || [];
  const list = document.getElementById("specimens");
  const byId = (id) => document.getElementById(id);
  const colour = { SAFE: "#17693f", SUSPICIOUS: "#8a5a00", MALICIOUS: "#b3262e" };

  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const canWatch = "IntersectionObserver" in window;

  // Rule names and points come from the rules table on this page, in the same order.
  const rules = [...document.querySelectorAll("#rules tbody tr")].map((row) => ({
    name: row.querySelector("th").textContent,
    points: Number(row.querySelector(".pts").textContent)
  }));
  // Which table row each saved reason string belongs to.
  const reasonRule = [
    /homoglyph/, /^Internationalised/, /brand spoofing/, /IP address/, /'@'/,
    /high-risk phishing TLD/, /credential-harvesting keywords/, /entropy/, /subdomain/, /HTTP transmission/
  ];

  const scan = byId("r-scan");
  const scanRows = rules.map((rule) => {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = rule.name;
    const mark = document.createElement("b");
    li.append(name, mark);
    scan.append(li);
    return li;
  });

  let timer;
  let current = 0;

  function paint(score, verdict) {
    byId("r-score").textContent = score;
    byId("r-verdict").textContent = verdict ? verdict.toLowerCase() : "checking";
    byId("r-verdict").style.background = verdict ? colour[verdict] : "#4a4944";
    byId("r-fill").style.width = `${score}%`;
    byId("r-fill").style.background = verdict ? colour[verdict] : "#4a4944";
  }

  function show(index, replay) {
    clearTimeout(timer);
    current = index;
    const { result, note } = samples[index];
    const matched = result.reasons.map((text) => reasonRule.findIndex((pattern) => pattern.test(text)));
    // Only draw the rule list if it accounts for the saved score exactly.
    const total = matched.reduce((sum, i) => sum + (rules[i] ? rules[i].points : NaN), 0);
    const explained = rules.length === reasonRule.length && Math.min(100, total) === result.risk_score;

    byId("r-url").textContent = result.url;
    byId("r-note").textContent = note;
    byId("r-live").textContent = "";
    [...list.children].forEach((button, i) => button.setAttribute("aria-pressed", String(i === index)));

    const reasons = result.reasons.length ? result.reasons : ["No rule matched."];
    const items = reasons.map((text) => {
      const li = document.createElement("li");
      li.textContent = text;
      return li;
    });
    byId("r-reasons").replaceChildren(...items);
    byId("r-scan-box").hidden = !explained;

    function settle(row) {
      const hit = matched.includes(row);
      // The second rule is not added on top of the first, so it is skipped when the first matches.
      const skipped = row === 1 && matched.includes(0);
      scanRows[row].className = hit ? "hit" : "miss";
      scanRows[row].querySelector("b").textContent = hit ? `+${rules[row].points}` : skipped ? "skipped" : "no";
    }

    function finish() {
      byId("r-url").classList.remove("scanning");
      byId("r-note").classList.remove("pending");
      items.forEach((li) => li.classList.remove("pending"));
      paint(result.risk_score, result.verdict);
    }

    byId("r-url").classList.remove("scanning");
    if (!replay || calm || !explained) {
      if (explained) scanRows.forEach((_, row) => settle(row));
      finish();
      if (replay) announce(result);
      return;
    }

    scanRows.forEach((li) => {
      li.className = "";
      li.querySelector("b").textContent = "";
    });
    items.forEach((li) => li.classList.add("pending"));
    byId("r-note").classList.add("pending");
    paint(0, null);
    void byId("r-url").offsetWidth; // restart the scan line
    byId("r-url").classList.add("scanning");

    let row = 0;
    let score = 0;
    const step = () => {
      if (row >= scanRows.length) {
        finish();
        announce(result);
        return;
      }
      settle(row);
      const reason = matched.indexOf(row);
      if (reason >= 0) {
        items[reason].classList.remove("pending");
        score = Math.min(100, score + rules[row].points);
        paint(score, null);
      }
      row += 1;
      timer = setTimeout(step, 160);
    };
    timer = setTimeout(step, 250);
  }

  function announce(result) {
    const reasons = result.reasons.length ? result.reasons.join(". ") : "No rule matched";
    byId("r-live").textContent = `Score ${result.risk_score} out of 100, ${result.verdict.toLowerCase()}. ${reasons}.`;
  }

  samples.forEach((sample, i) => {
    const button = document.createElement("button");
    button.type = "button";
    const label = document.createElement("span");
    label.textContent = sample.label;
    const address = document.createElement("code");
    address.textContent = sample.result.url;
    button.append(label, address);
    button.addEventListener("click", () => show(i, true));
    list.append(button);
  });

  function whenSeen(element, run, threshold) {
    const watcher = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        watcher.disconnect();
        run();
      }
    }, { threshold });
    watcher.observe(element);
  }

  if (samples.length) {
    show(0, false);
    // Replay the first sample once the panel is on screen, unless one has been picked already.
    if (!calm && canWatch) {
      let picked = false;
      list.addEventListener("click", () => { picked = true; }, { once: true });
      whenSeen(byId("r-url"), () => { if (!picked) show(current, true); }, 1);
    }
  }

  if (!calm && canWatch) {
    const targets = document.querySelectorAll(
      ".bench h2, .bench .lede, .block h2, .block .lede, .flow li, .shot-row figure, .rules h2, .rules .lede, .rules tbody tr, .thresholds, .limits div, .setup-grid > div"
    );
    targets.forEach((element) => {
      // Only hide what is still below the screen, so nothing visible blinks out.
      if (element.getBoundingClientRect().top < window.innerHeight) return;
      if (element.matches("li, figure, .limits div, .setup-grid > div")) {
        element.style.setProperty("--i", [...element.parentElement.children].indexOf(element) % 3);
      }
      element.classList.add("v-wait");
      whenSeen(element, () => element.classList.replace("v-wait", "v-in"), 0.1);
    });
  }
})();
