/* ==========================================================================
   WARDEN — Animated Background
   A canvas "digital rain" effect themed around scan tokens instead of random
   glyphs: hex hashes, IPs, function calls from the actual detection engine,
   and status codes. Purely decorative — gives the page a "live system"
   feel without shipping a heavy video file.
   ========================================================================== */

(function () {
  "use strict";

  const canvas = document.getElementById("matrixCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");

  const TOKENS = [
    "0x4F2A9C", "0xA31B02", "0xFF00D2", "192.168.1.14", "10.0.0.7",
    "SCAN_OK", "FLAGGED", "TYPOSQUAT_CHECK()", "if(risk>80)", "return verdict",
    "checkTLD()", "levenshtein()", "SSL_HANDSHAKE", "ALERT", "CLEAR",
    "analyzeURL()", "getHost()", "0xE291FA", "0x00FF41", "HEUR_MATCH",
    "verifyDomain()", "risk += weight", "punycode?", "score: 91", "score: 4",
    "@redirect", "xn--80ak6aa92e", "THREAT_INTEL", "hash.sha256", "0x1C77B4"
  ];

  let columns = [];
  let fontSize = 14;
  let width, height;

  function resize() {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
    const columnCount = Math.floor(width / 130);
    columns = Array.from({ length: columnCount }, (_, i) => ({
      x: i * 130 + Math.random() * 40,
      y: Math.random() * -height,
      speed: 0.4 + Math.random() * 0.9,
      token: TOKENS[Math.floor(Math.random() * TOKENS.length)],
      hue: Math.random() > 0.5 ? "cyan" : "violet",
      flicker: Math.random()
    }));
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);
    ctx.font = `${fontSize}px 'IBM Plex Mono', monospace`;

    for (const col of columns) {
      const alpha = 0.10 + Math.sin(col.flicker) * 0.05;
      ctx.fillStyle = col.hue === "cyan"
        ? `rgba(79,227,208,${Math.max(0.04, alpha)})`
        : `rgba(140,124,247,${Math.max(0.04, alpha)})`;
      ctx.fillText(col.token, col.x, col.y);

      if (!prefersReducedMotion) {
        col.y += col.speed;
        col.flicker += 0.01;

        if (col.y > height + 20) {
          col.y = -20 - Math.random() * 200;
          col.token = TOKENS[Math.floor(Math.random() * TOKENS.length)];
          col.speed = 0.4 + Math.random() * 0.9;
        }
      }
    }

    if (!prefersReducedMotion) requestAnimationFrame(draw);
  }

  const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  window.addEventListener("resize", resize);
  resize();
  draw();
})();
