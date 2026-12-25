// Browser smoke test for the project page.
//   BASE_URL=http://localhost:4101/ BROWSERS=chromium,firefox,webkit node tests/smoke/smoke.mjs
// Needs the `playwright` package and the browsers it names. The first check downloads
// Pyodide from cdn.jsdelivr.net, so this test needs network access.
import { chromium, firefox, webkit } from "playwright";

const BASE = process.env.BASE_URL || "http://localhost:4101/";
const engines = { chromium, firefox, webkit };
const wanted = (process.env.BROWSERS || "chromium").split(",");
const CASES = [
  // [typed address, expected verdict, words the verdict line may show]
  ["paypa1.com/signin", "malicious"],
  ["https://\u0430pple.com/", "malicious"], // Cyrillic a
  ["https://googleapis.com/", "safe"],
  ["https://purchase.com/", "safe"],
];

let failures = 0;
const fail = (where, what) => { failures += 1; console.error(`FAIL [${where}] ${what}`); };

for (const name of wanted) {
  const browser = await engines[name].launch();
  for (const [width, height] of [[1280, 900], [390, 844]]) {
    const where = `${name} ${width}px`;
    const page = await browser.newPage({ viewport: { width, height } });
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    await page.goto(BASE, { waitUntil: "load" });

    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 0) fail(where, `page is ${overflow}px wider than the viewport`);

    for (const [address, expected] of CASES) {
      await page.fill("#url", address);
      await page.click("#submit");
      try {
        await page.waitForFunction(
          (want) => document.getElementById("r-verdict")?.textContent.trim() === want,
          expected, { timeout: 120000 });
        console.log(`ok   [${where}] ${address} -> ${expected}`);
      } catch {
        const got = await page.textContent("#r-verdict");
        fail(where, `${address}: expected ${expected}, page shows "${got}"`);
      }
    }
    for (const e of errors) fail(where, `console error: ${e}`);
    await page.close();
  }
  await browser.close();
}
if (failures) { console.error(`${failures} failure(s)`); process.exit(1); }
console.log("smoke test passed");
