/* ==========================================================================
   WARDEN — App
   Wires the scanner UI to js/engine.js and populates the detection-engine
   grid. Depends on window.WardenEngine (see engine.js).
   ========================================================================== */

(function () {
  "use strict";

  const { analyzeURL, analyzeMessage, verdictFor } = window.WardenEngine;

  let mode = "url";
  const input = document.getElementById("scanInput");
  const modeUrlBtn = document.getElementById("modeUrlBtn");
  const modeEmailBtn = document.getElementById("modeEmailBtn");
  const scanBtn = document.getElementById("scanBtn");

  function setMode(m) {
    mode = m;
    modeUrlBtn.classList.toggle("active", m === "url");
    modeEmailBtn.classList.toggle("active", m === "email");
    input.placeholder = m === "url"
      ? "Paste a URL, e.g. http://paypal-secure-login.verify-account.top/signin"
      : "Paste the email or message text, e.g. \"Dear Customer, your account will be suspended in 24 hours. Verify now: http://...\"";
  }

  modeUrlBtn.addEventListener("click", () => setMode("url"));
  modeEmailBtn.addEventListener("click", () => setMode("email"));

  const samples = {
    url: "http://paypal-secure-login.verify-account-update.top/signin?redirect=account@paypal.com",
    email: "Dear Customer,\n\nYour account has been temporarily suspended due to unusual activity. You must verify your password and card number within 24 hours or your account will be permanently disabled.\n\nVerify now: http://192.168.4.22/secure-update/login.php\n\nRegards,\nAccount Security Team"
  };

  document.getElementById("sampleBtn").addEventListener("click", () => {
    input.value = samples[mode];
  });

  scanBtn.addEventListener("click", () => {
    const raw = input.value.trim();
    if (!raw) return;

    scanBtn.classList.add("scanning");
    scanBtn.disabled = true;

    // tiny artificial delay so the spinner + gauge animation reads as "analysis"
    setTimeout(() => {
      const result = mode === "url" ? analyzeURL(raw) : analyzeMessage(raw);
      render(result);
      scanBtn.classList.remove("scanning");
      scanBtn.disabled = false;
    }, 450);
  });

  function render(result) {
    const { signals, score } = result;
    const v = verdictFor(score);

    const circumference = 301.6;
    const offset = circumference - (score / 100) * circumference;
    const arc = document.getElementById("gaugeArc");
    arc.style.stroke = v.color;
    arc.style.strokeDashoffset = offset;

    document.getElementById("gaugeScore").textContent = score;
    const tag = document.getElementById("verdictTag");
    tag.textContent = v.tier;
    tag.style.background = v.bg;
    tag.style.color = v.color;
    document.getElementById("verdictTitle").textContent = v.title;
    document.getElementById("verdictDesc").textContent = v.desc;

    const list = document.getElementById("signalsList");
    list.innerHTML = "";
    const sorted = [...signals].sort((a, b) => (b.hit - a.hit) || (b.weight - a.weight));
    for (const s of sorted) {
      const row = document.createElement("div");
      row.className = "signal-row" + (s.hit ? " hit" : "");
      row.title = s.detail;
      row.innerHTML = `
        <span class="signal-dot" style="background:${s.hit ? v.color : "var(--border)"}"></span>
        <span class="signal-name">${s.name}</span>
        <span class="signal-weight">${s.hit ? "+" + s.weight : "—"}</span>
      `;
      list.appendChild(row);
    }
  }

  const engineCards = [
    { icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-4z"/></svg>', color: "var(--cyan)", title: "Domain & Structure", desc: "IP-literal hosts, punycode homographs, excessive subdomains, and abnormal URL length." },
    { icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20l9-5-9-5-9 5 9 5z"/><path d="M12 20v-9"/><path d="M3 10l9-5 9 5"/></svg>', color: "var(--violet)", title: "Brand Impersonation", desc: "Levenshtein-distance matching against known brand names to catch typosquats and lookalike domains." },
    { icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>', color: "var(--amber)", title: "Urgency Framing", desc: "Language patterns engineered to trigger fast, unconsidered action — deadlines, threats, and lockout warnings." },
    { icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>', color: "var(--red)", title: "Credential Harvesting", desc: "Direct requests for passwords, OTPs, card numbers, or other data no legitimate service asks for by message." },
    { icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16v16H4z"/><path d="M4 4l8 8 8-8"/></svg>', color: "var(--orange)", title: "Sender Mismatch", desc: "Brand claims paired with free consumer email domains, or a display name that doesn't match the sending address." },
    { icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l3 7h7l-5.5 4.5L18 21l-6-4-6 4 1.5-7.5L2 9h7z"/></svg>', color: "var(--cyan)", title: "Payload Indicators", desc: "Executable-style attachment extensions and embedded redirect tricks that hide the true destination." }
  ];

  const grid = document.getElementById("engineGrid");
  engineCards.forEach(c => {
    const el = document.createElement("div");
    el.className = "engine-card";
    el.innerHTML = `
      <div class="engine-icon" style="background:${c.color}22; color:${c.color};">${c.icon}</div>
      <h3>${c.title}</h3>
      <p>${c.desc}</p>
    `;
    grid.appendChild(el);
  });
})();
