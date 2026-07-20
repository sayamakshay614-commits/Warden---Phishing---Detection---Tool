/* ==========================================================================
   WARDEN — Live Feed Simulator
   Continuously appends simulated scan-log lines to the hero terminal panel,
   giving the impression of a detection engine running in real time.
   Purely cosmetic — the actual scanner below runs on real user input.
   ========================================================================== */

(function () {
  "use strict";

  const feedBody = document.getElementById("feedBody");
  if (!feedBody) return;

  const CLEAR_TARGETS = [
    "github.com", "docs.google.com", "stripe.com", "wikipedia.org",
    "cloudflare.com", "mozilla.org", "npmjs.com", "figma.com"
  ];

  const RISKY_TARGETS = [
    "paypa1-secure.verify-login.top", "192.168.4.22/secure-update",
    "micros0ft-account.support-id.xyz", "amaz0n-billing.confirm-now.club",
    "chase-alert.account-verify.men", "apple-id.locked-support.icu",
    "docusign.file-share.link", "bankofamerica.wire-confirm.work"
  ];

  const MAX_LINES = 6;
  let lineCount = 0;

  function randomOf(arr) { return arr[Math.floor(Math.random() * arr.length)]; }

  function timestamp() {
    const now = new Date();
    const pad = n => String(n).padStart(2, "0");
    return `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
  }

  function nextEntry() {
    const isRisky = Math.random() < 0.42;
    const target = isRisky ? randomOf(RISKY_TARGETS) : randomOf(CLEAR_TARGETS);

    let score, verdictClass, verdictLabel;
    if (isRisky) {
      score = 55 + Math.floor(Math.random() * 44);
      verdictClass = score >= 80 ? "verdict-danger" : "verdict-warn";
      verdictLabel = score >= 80 ? "CRITICAL" : "FLAGGED";
    } else {
      score = Math.floor(Math.random() * 20);
      verdictClass = "verdict-clear";
      verdictLabel = "CLEAR";
    }

    return { target, score, verdictClass, verdictLabel };
  }

  function appendLine() {
    const entry = nextEntry();
    const line = document.createElement("div");
    line.className = "feed-line";
    line.innerHTML =
      `<span class="ts">[${timestamp()}]</span> ` +
      `<span class="arrow">SCAN →</span> ` +
      `<span class="target">${entry.target}</span> ` +
      `<span class="arrow">...</span> ` +
      `<span class="${entry.verdictClass}">${entry.verdictLabel} (${entry.score}/100)</span>`;
    feedBody.appendChild(line);
    lineCount++;

    while (feedBody.children.length > MAX_LINES) {
      feedBody.removeChild(feedBody.firstElementChild);
    }
  }

  // seed a few lines immediately, then keep appending on an interval
  for (let i = 0; i < 4; i++) appendLine();
  setInterval(appendLine, 2200);
})();
