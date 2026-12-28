# Vanguard

![Vanguard: phishing URL scoring for Chrome](banner.png)

Vanguard is a Manifest V3 Chrome extension with a small FastAPI service behind it. The service scores a web address against ten fixed rules and returns a score, a verdict and the rules that matched. It runs on your own machine.

The repository is still named `PhishGuard`, the project's earlier name.

**Try it without installing anything:** the [project page](https://harctik.github.io/PhishGuard/) scores any address in your browser. It runs the same `detector.py` through Pyodide in a web worker, loaded the first time you check an address, and the address you type never leaves the tab. The first check downloads about 6 MB of Python runtime from cdn.jsdelivr.net.

## What it does

1. After a page loads, `content.js` sends that page's address to the service worker, which posts it to `http://localhost:8000/scan`. Only `http` and `https` addresses are sent. The `#` fragment is removed first, and a username or password in the address is replaced by the word `redacted`.
2. If the verdict is `MALICIOUS`, a dismissible warning bar appears at the top of the page. It names the first reason, offers a way back, and slides in and out (instantly if the system asks for reduced motion). When a single-page site changes address without reloading, the new address is scanned too.
3. The toolbar popup scans the active tab each time you open it. It shows the host, the score and the points each matched rule added, and has a "Check again" button. If the service is not running it says so and gives the command to start it.
4. If a page can't be checked (the service doesn't answer within 5 seconds, it returns an error, or the address isn't a web address), the verdict is `UNKNOWN`. The toolbar icon shows `?`, no bar is drawn, and the popup says the page was not checked.

It looks only at the address. It does not read page content or links, block navigation, cache results or use a blocklist.

## The popup

| High risk | No rule matched | Service not running |
|---|---|---|
| <img src="docs/screenshots/popup_threat_alert.png" width="260" alt="Popup with a high risk score"> | <img src="docs/screenshots/popup_secure.png" width="260" alt="Popup with a score of 0"> | <img src="docs/screenshots/popup_offline.png" width="260" alt="Popup reporting the page was not checked"> |

These are headless Chromium renders of the shipped popup, loaded as an unpacked extension. The tab lookup was stubbed to supply a sample address, and the scores came from the backend running locally. The offline image was taken with the backend stopped.

## Scoring rules

Points add up and are capped at 100. Source: [backend/detector.py](backend/detector.py).

| Rule | Matches when | Points |
|---|---|---|
| Lookalike characters | A hostname label, decoded from punycode, spells a listed brand with lookalike letters, accents or digits (60). Or it mixes writing systems (Latin with Chinese, Japanese or Korean is allowed), is wholly Latin-looking Cyrillic or Greek, or doesn't decode (45) | 60 or 45 |
| Internationalised name | Any other hostname with a punycode label (`xn--`) or a non-ASCII character. Not added on top of the rule above | 15 |
| Brand name | The hostname names paypal, apple, google, microsoft, amazon, netflix, chase, wellsfargo, bankofamerica, binance or coinbase on a domain that isn't the brand's own. `apple`, `amazon` and `chase` count only as whole words, alone or joined to words like `id` or `login`. A brand name directly in front of an accepted ending (`.com`, a listed `co.` or `com.` ending, or `.de` `.fr` `.it` `.es` `.nl` `.ca` `.in` `.ie` `.at` `.be` `.ch` `.se` `.pl`), and a short list of domains the brands run (such as `googleapis.com`), are treated as the brand's own | 40 |
| IP address | The host is an IPv4 address, written any way a browser accepts (dotted, whole number, hex, octal), or an IPv6 address | 35 |
| At sign | There is an `@` before the hostname, so what reads like the site is only a username. An `@` in the path or query does not count | 30 |
| Risky ending | The hostname ends in `.xyz` `.top` `.buzz` `.club` `.work` `.cfd` `.sbs` or `.cam` | 20 |
| Sign-in words | The path or query contains at least two of: login, signin, verify, secure, update, banking, account, password, credential, auth, wallet, recover | 20 |
| Random-looking host | Shannon entropy of the hostname is above 4.2 | 20 |
| Deep subdomains | Three or more labels sit in front of the registrable domain (`example.com`, `example.co.uk`) | 15 |
| No HTTPS | The scheme is not `https` (an address without a scheme is treated as `http`) | 10 |

| Score | Verdict |
|---|---|
| 0 to 24 | `SAFE` |
| 25 to 59 | `SUSPICIOUS` |
| 60 to 100 | `MALICIOUS` |

`SAFE` means few or no rules matched. It does not mean the site is trustworthy.

## Known limits

- It only reads the address. A phishing page on an ordinary-looking or hijacked domain scores low. There is no blocklist, reputation lookup or page analysis.
- There is no spelling check: `microsfot.com` passes. Only lookalike letters, accents and a few digits are read as the letters they imitate.
- Words can collide. `green-apple-farm.com` is flagged because `apple` is a whole word there.
- The brand list, the lookalike letter table, the list of brand-run domains and the list of two-part endings are short and hand-picked. The endings list is not the Public Suffix List. A brand name on an accepted ending is trusted without checking who owns it.
- A genuine name that mixes writing systems, or a real word spelled only with the listed Cyrillic or Greek letters, gets 45.
- It warns after the page has loaded. Navigation is not blocked.
- When a page can't be checked, the signs are the `?` on the toolbar icon and the popup. Nothing appears in the page.
- Every web address you visit with the extension on, including its query string, is sent to `localhost:8000` over plain HTTP. Fragments are removed and any username or password is replaced first. The traffic stays on your machine, but whatever program is listening on that port receives it. If you change `API_ENDPOINT` in [extension/shared.js](extension/shared.js) to another machine, use HTTPS and update the extension's text and permissions, which name `localhost:8000`.
- The API has no authentication. Cross-origin browser access is limited to extensions (any extension ID) and pages served from `localhost`, `127.0.0.1` or `[::1]`. This does not restrict other programs, so keep it bound to localhost.
- Addresses longer than 8192 characters are not scored.

## Setup

```bash
git clone https://github.com/harctik/PhishGuard.git
cd PhishGuard
python -m venv venv

# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

pip install -r requirements.txt
uvicorn backend.main:app --port 8000
```

Then load the extension:

1. Open `chrome://extensions/`.
2. Turn on Developer mode.
3. Choose Load unpacked and select the `PhishGuard/extension` folder.

### Tests

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
node --test tests/extension.test.js
```

The second command tests the extension scripts against a stubbed browser and needs Node.js. `tests/test_demo.py` checks that the copy of the detector used by the project page is identical to `backend/detector.py`, and that the page's sample results are current. If it fails, run `python scripts/sync_demo.py`.

## API

| Route | Purpose |
|---|---|
| `GET /` | Service name and version |
| `GET /health` | Health check |
| `POST /scan` | Score one address: `{"url": "..."}`. An empty, unparseable or over-long (more than 8192 characters) address returns 400. |
| `POST /scan/bulk` | Score up to 100 addresses of up to 8192 characters each: `{"urls": ["..."]}`. Going over either limit returns 400. An unparseable address gets an `UNKNOWN` entry with a `null` score. Blank entries are skipped. |

Response from `POST /scan` for `http://paypa1.com/login/verify`, with the `parts` and `features` blocks left out:

```json
{
  "url": "http://paypa1.com/login/verify",
  "hostname": "paypa1.com",
  "domain": "paypa1.com",
  "risk_score": 90,
  "verdict": "MALICIOUS",
  "warn": true,
  "entropy": 2.9219,
  "reasons": [
    "Lookalike characters spell a brand name: paypal",
    "Multiple credential-harvesting keywords found: login, verify",
    "Unencrypted HTTP transmission"
  ],
  "matches": [
    { "rule": "lookalike", "title": "Lookalike characters", "points": 60, "part": "host" },
    { "rule": "words", "title": "Sign-in words", "points": 20, "part": "path" },
    { "rule": "http", "title": "No HTTPS", "points": 10, "part": "scheme" }
  ],
  "homoglyph_analysis": {
    "imitates": ["paypal"],
    "swaps": [
      { "char": "1", "codepoint": "U+0031", "name": "DIGIT ONE", "looks_like": "l" }
    ],
    "spoofed": true
  }
}
```

Each entry in `matches` also carries a `reason` and a longer `detail`. The `matches` list is what the popup and the project page display.

## Layout

```text
PhishGuard/
├── backend/
│   ├── main.py              # FastAPI routes
│   └── detector.py          # Scoring rules, standard library only
├── extension/
│   ├── manifest.json        # Manifest V3 configuration
│   ├── shared.js            # Address cleanup, backend call, badge
│   ├── background.js        # Service worker that handles page scans
│   ├── content.js           # Sends the page address, draws the warning bar
│   ├── fonts/, icons/
│   └── popup/               # Toolbar popup
├── docs/                    # Project page (GitHub Pages)
│   ├── index.html, site.css, site.js
│   ├── worker.js, engine.js # Pyodide worker that runs py/detector.py
│   ├── py/detector.py       # Copy of backend/detector.py
│   ├── 404.html, assets/, fonts/, screenshots/
├── scripts/sync_demo.py     # Refreshes docs/py and docs/samples.js
├── tests/
│   ├── test_vanguard.py     # Detector and API
│   ├── test_demo.py         # Project page stays in sync with the detector
│   ├── extension.test.js    # Extension scripts
│   └── smoke/               # Browser smoke test of the project page
├── LICENSE
├── pyproject.toml
├── requirements.txt         # Runtime
└── requirements-dev.txt     # Tests and lint
```

## Licence

[MIT](LICENSE). The bundled fonts (IBM Plex, Michroma) are under the SIL Open Font Licence; the licence texts are in `docs/fonts/`.

Built by [Avvari Naga Harthikanand](https://github.com/harctik).
