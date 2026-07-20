# 🛡️ Warden — AI-Powered Phishing Detection Platform

**Warden** analyzes URLs and message text against a weighted bank of phishing signals and returns a scored, explainable verdict — entirely client-side, in real time.

![License](https://img.shields.io/badge/license-MIT-4FE3D0?style=flat-square)
![No Dependencies](https://img.shields.io/badge/dependencies-0-8C7CF7?style=flat-square)
![Build](https://img.shields.io/badge/build-none%20required-F5A623?style=flat-square)
![Made with](https://img.shields.io/badge/made%20with-HTML%20·%20CSS%20·%20JS-E7ECF7?style=flat-square)

> Educational / portfolio cybersecurity project. Scoring is heuristic-based and explainable by design — it is **not** a trained ML model and is not a substitute for a production email-security or threat-intel pipeline. See [Disclaimer](#-disclaimer).

---

## ✨ Features

- **Dual-mode scanner** — analyze a raw URL or a full email/message body (which also extracts and scores any embedded links).
- **24 independent heuristics** across six signal families: domain structure, brand impersonation, urgency framing, credential harvesting, sender mismatch, and payload indicators.
- **Explainable scoring** — every triggered signal is listed with its weight and a plain-English reason, never just a black-box number.
- **Typosquat detection** using Levenshtein-distance matching against a bank of commonly impersonated brands.
- **Live simulated threat feed** — an animated terminal panel that continuously "scans" sample domains, for a live-system feel on first load.
- **Ambient code-rain background** rendered on `<canvas>`, themed around real function calls and scan tokens from the engine — no video file required, so the page stays lightweight and works offline.
- **Zero dependencies, zero build step.** Pure HTML/CSS/JS — clone it and open `index.html`.
- Fully responsive, keyboard-accessible, and respects `prefers-reduced-motion`.

---

## 🖥️ Live Demo

Open [`index.html`](./index.html) directly in a browser, or serve the folder with any static file server:

```bash
# Option 1 — just open it
open index.html          # macOS
start index.html         # Windows

# Option 2 — serve it (recommended for consistent asset paths)
npx serve .
# or
python3 -m http.server 8000
```

To deploy on **GitHub Pages**: `Settings → Pages → Deploy from branch → main / root`.

---

## 📁 Project Structure

```
warden-phishing-detector/
├── index.html              # Page structure, sections, markup
├── css/
│   └── style.css           # All styling — tokens, layout, components, animations
├── js/
│   ├── engine.js            # Pure heuristic detection engine (window.WardenEngine)
│   ├── matrix-bg.js          # Canvas background animation
│   ├── terminal-feed.js       # Simulated live scan feed
│   └── app.js               # UI wiring — scanner logic, DOM rendering
├── assets/
│   └── favicon.svg
├── LICENSE
├── .gitignore
└── README.md
```

---

## 🧠 How the Detection Engine Works

`js/engine.js` exposes `window.WardenEngine` with three pure functions:

```js
WardenEngine.analyzeURL(rawUrl)      // → { signals: [...], score: 0-100 }
WardenEngine.analyzeMessage(rawText) // → { signals: [...], score: 0-100 }
WardenEngine.verdictFor(score)       // → { tier, color, title, desc }
```

Each analysis pass runs the input through a bank of independent heuristics. Every heuristic contributes a fixed weight **only if its specific pattern is triggered** — no single signal decides the outcome on its own:

| Family | Example checks |
|---|---|
| **Domain & Structure** | Raw IP as host, punycode/IDN homographs, excessive subdomains, unusually long URLs |
| **Brand Impersonation** | Levenshtein distance against known brand names, brand keywords hidden in subdomains |
| **Urgency Framing** | "act now", "24 hours", "account suspended", generic greetings |
| **Credential Harvesting** | Direct requests for passwords, OTPs, card numbers |
| **Sender Mismatch** | Brand claims paired with free-mail domains (gmail, outlook, etc.) |
| **Payload Indicators** | Risky attachment extensions, embedded `//` redirect tricks |

Triggered weights are summed and normalized to a **0–100 risk score**, then mapped to one of four tiers:

| Score | Tier | Meaning |
|---|---|---|
| 0–24 | 🟢 Low Risk | No strong indicators triggered |
| 25–54 | 🟡 Medium Risk | Some suspicious patterns found |
| 55–79 | 🟠 High Risk | Multiple strong indicators triggered together |
| 80–100 | 🔴 Critical | Matches a layered phishing profile |

---

## 🛠️ Tech Stack

- **HTML5** — semantic structure
- **CSS3** — custom properties, grid/flex layout, no preprocessor
- **Vanilla JavaScript (ES6+)** — no frameworks, no bundler
- **Canvas API** — background animation
- **Google Fonts** — Space Grotesk, IBM Plex Mono, Inter

---

## 🗺️ Roadmap Ideas

Good next steps if you fork this for a deeper security project:

- [ ] Swap the heuristic engine for a trained classifier (e.g. logistic regression / small transformer over the same feature set)
- [ ] Wire in a real threat-intel source (Google Safe Browsing API, VirusTotal, PhishTank)
- [ ] Add domain age / WHOIS lookups via a backend proxy
- [ ] Persist scan history with `localStorage` or a lightweight backend
- [ ] Add a browser extension wrapper for inline scanning

---

## ⚠️ Disclaimer

Warden is a **portfolio/educational project**. Its scoring is rule-based and intentionally transparent so every decision can be explained — it does not call any external threat-intelligence service and should not be relied on as a sole line of defense. The simulated "live feed" on the homepage is cosmetic and uses hardcoded sample domains; it does not reflect real network activity.

---

## 📄 License

Released under the [MIT License](./LICENSE).

---

## 🙌 Contributing

Issues and pull requests are welcome. If you extend the detection engine, please keep `js/engine.js` dependency-free so it can be reused outside the browser (e.g. in a Node CLI or test suite).
