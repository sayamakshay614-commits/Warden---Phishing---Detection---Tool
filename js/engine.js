/* ==========================================================================
   WARDEN — Detection Engine
   Pure heuristic scoring logic. No network calls, no dependencies.
   Exposed on window.WardenEngine for use by app.js
   ========================================================================== */

(function (global) {
  "use strict";

  const BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook",
    "instagram", "linkedin", "chase", "bankofamerica", "wellsfargo", "dropbox",
    "docusign", "adobe", "outlook", "office365", "coinbase", "binance", "irs",
    "usps", "fedex", "dhl"
  ];

  const SUSPICIOUS_TLDS = [
    "zip", "top", "xyz", "club", "work", "link", "gq", "tk", "country", "kim",
    "men", "loan", "click", "fit", "rest", "cam", "surf", "icu"
  ];

  const URGENCY_WORDS = [
    "urgent", "immediately", "act now", "suspended", "24 hours", "expire",
    "verify now", "final notice", "limited time", "act fast", "account locked",
    "unauthorized", "restricted"
  ];

  const CREDENTIAL_WORDS = [
    "password", "ssn", "social security", "otp", "one-time code", "card number",
    "cvv", "pin number", "login credentials", "bank details"
  ];

  const CONSEQUENCE_WORDS = [
    "account closed", "legal action", "fine", "penalty", "permanently disabled",
    "access revoked"
  ];

  const GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued", "dear account holder", "dear member"
  ];

  const RISKY_ATTACH = [".exe", ".scr", ".js", ".vbs", ".bat", ".jar", ".html.zip", ".hta"];

  const FREEMAIL_DOMAINS = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "icloud.com"];

  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        dp[i][j] = a[i - 1] === b[j - 1]
          ? dp[i - 1][j - 1]
          : 1 + Math.min(dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
      }
    }
    return dp[m][n];
  }

  function extractHost(url) {
    try {
      let u = url.trim();
      if (!/^https?:\/\//i.test(u)) u = "http://" + u;
      return new URL(u);
    } catch (e) {
      return null;
    }
  }

  function finalize(signals) {
    const maxPossible = signals.reduce((s, x) => s + x.weight, 0);
    const raw = signals.filter(s => s.hit).reduce((s, x) => s + x.weight, 0);
    const score = Math.min(100, Math.round((raw / maxPossible) * 100 * 1.35));
    return { signals, score };
  }

  function analyzeURL(rawInput) {
    const signals = [];
    const push = (name, weight, hit, detail) => signals.push({ name, weight, hit, detail });
    const urlObj = extractHost(rawInput);
    const hasProtocolHttps = /^https:\/\//i.test(rawInput.trim());

    if (!urlObj) {
      push("Malformed URL structure", 14, true, "Could not be parsed as a valid URL.");
      return finalize(signals);
    }

    const host = urlObj.hostname.toLowerCase();
    const path = urlObj.pathname.toLowerCase();
    const full = rawInput.toLowerCase();

    const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    push("Raw IP address used as host", 16, isIP,
      isIP ? `Host is a literal IP (${host}) instead of a domain name.` : "Host is a standard domain name.");

    const hasAt = rawInput.includes("@");
    push("'@' redirect obfuscation", 15, hasAt,
      hasAt ? "URL contains '@', which browsers ignore everything before when resolving the host." : "No '@' obfuscation detected.");

    const isPunycode = host.includes("xn--");
    push("Punycode / IDN homograph encoding", 13, isPunycode,
      isPunycode ? "Domain uses punycode, often used to mimic Latin-script brand names." : "No punycode encoding detected.");

    const labels = host.split(".");
    const excessSub = labels.length >= 5;
    push("Excessive subdomain depth", 8, excessSub,
      excessSub ? `${labels.length} domain labels — deep subdomain chains often mask the real registrable domain.` : "Subdomain depth is normal.");

    const tld = labels[labels.length - 1];
    const suspiciousTld = SUSPICIOUS_TLDS.includes(tld);
    push("Suspicious top-level domain", 9, suspiciousTld,
      suspiciousTld ? `".${tld}" is a low-cost TLD frequently abused in phishing campaigns.` : "TLD is not on the high-abuse list.");

    const hyphenCount = (host.match(/-/g) || []).length;
    push("Multiple hyphens in domain", 6, hyphenCount >= 2,
      hyphenCount >= 2 ? `${hyphenCount} hyphens in "${host}" — a common typosquatting pattern.` : "Hyphen usage is normal.");

    const registrable = labels.slice(-2).join(".").split(".")[0];
    let closestBrand = null, closestDist = 99;
    for (const b of BRANDS) {
      const d = levenshtein(registrable, b);
      if (d < closestDist) { closestDist = d; closestBrand = b; }
    }
    const isTyposquat = closestDist > 0 && closestDist <= 2 && registrable !== closestBrand;
    const brandInSubdomain = BRANDS.some(b => host.includes(b) && !registrable.includes(b));
    const typosquatHit = isTyposquat || brandInSubdomain;
    push("Brand impersonation / typosquat", 20, typosquatHit,
      typosquatHit
        ? (brandInSubdomain
          ? "Brand name appears in a subdomain, not the actual registered domain — a classic disguise."
          : `Domain "${registrable}" is suspiciously close to known brand "${closestBrand}".`)
        : "No close match to known brand names detected.");

    push("Missing HTTPS encryption", 7, !hasProtocolHttps,
      !hasProtocolHttps ? "Connection is not declared as HTTPS." : "Uses HTTPS.");

    const isLong = rawInput.length > 75;
    push("Unusually long URL", 6, isLong,
      isLong ? `${rawInput.length} characters — excessive length is often used to bury the real destination.` : "URL length is typical.");

    const kwHit = ["verify", "secure", "update", "confirm", "login", "account", "password", "suspended", "unlock", "invoice", "signin", "validate"]
      .some(k => path.includes(k) || full.includes(k));
    push("Credential-lure keywords in path", 10, kwHit,
      kwHit ? "Path contains urgency/credential-themed keywords (verify, secure, login, etc.)." : "No lure keywords found in path.");

    const hasPort = !!urlObj.port;
    push("Non-standard port specified", 5, hasPort,
      hasPort ? `Explicit port :${urlObj.port} is unusual for a legitimate consumer-facing link.` : "No unusual port specified.");

    const afterProto = rawInput.replace(/^https?:\/\//i, "");
    const doubleSlash = afterProto.includes("//");
    push("Embedded redirect ('//') in path", 9, doubleSlash,
      doubleSlash ? "A second '//' appears after the host, which can smuggle a redirect target." : "No embedded redirect pattern found.");

    return finalize(signals);
  }

  function analyzeMessage(rawInput) {
    const signals = [];
    const push = (name, weight, hit, detail) => signals.push({ name, weight, hit, detail });
    const text = rawInput.toLowerCase();

    const urgencyHit = URGENCY_WORDS.some(w => text.includes(w));
    push("Urgency / pressure language", 14, urgencyHit,
      urgencyHit ? "Message uses time-pressure phrasing designed to short-circuit careful reading." : "No urgency language detected.");

    const greetHit = GENERIC_GREETINGS.some(w => text.includes(w));
    push("Generic, non-personalized greeting", 7, greetHit,
      greetHit ? "Uses a generic salutation instead of the recipient's actual name." : "Greeting appears personalized or absent.");

    const credHit = CREDENTIAL_WORDS.some(w => text.includes(w));
    push("Requests credentials or sensitive data", 20, credHit,
      credHit ? "Message asks the reader to supply a password, code, or financial detail directly." : "No direct request for sensitive data found.");

    const consequenceHit = CONSEQUENCE_WORDS.some(w => text.includes(w));
    push("Threatens a consequence for inaction", 12, consequenceHit,
      consequenceHit ? "Message threatens account loss, legal action, or a penalty." : "No consequence-based threats detected.");

    const urlMatches = rawInput.match(/https?:\/\/[^\s)]+|www\.[^\s)]+/gi) || [];
    let embeddedHit = false, worstUrlNote = "";
    if (urlMatches.length) {
      let worstScore = -1;
      for (const u of urlMatches) {
        const r = analyzeURL(u);
        if (r.score > worstScore) { worstScore = r.score; worstUrlNote = `Embedded link "${u}" scores ${r.score}/100 on its own.`; }
      }
      embeddedHit = worstScore >= 30;
    }
    push("Embedded link carries its own risk signals", 15, embeddedHit,
      urlMatches.length ? worstUrlNote : "No links found embedded in the message.");

    const capsWords = (rawInput.match(/\b[A-Z]{4,}\b/g) || []).length;
    const excessCaps = capsWords >= 3;
    push("Excessive capitalization / shouting", 5, excessCaps,
      excessCaps ? `${capsWords} all-caps words — a common low-effort urgency tactic.` : "Capitalization looks normal.");

    const attachHit = RISKY_ATTACH.some(ext => text.includes(ext));
    push("Risky attachment extension referenced", 13, attachHit,
      attachHit ? "Message references an executable-style attachment extension." : "No risky attachment types referenced.");

    const freemailClaim = FREEMAIL_DOMAINS.some(d => text.includes(d)) && BRANDS.some(b => text.includes(b));
    push("Brand claim from a free-mail domain", 11, freemailClaim,
      freemailClaim ? "Message references a known brand while the sending address is a free consumer email domain." : "No free-mail / brand mismatch detected.");

    const exclaimHit = (rawInput.match(/!/g) || []).length >= 3;
    push("Excessive exclamation punctuation", 3, exclaimHit,
      exclaimHit ? "Three or more exclamation marks — often paired with urgency framing." : "Punctuation looks normal.");

    return finalize(signals);
  }

  function verdictFor(score) {
    if (score <= 24) return { tier: "LOW RISK", color: "var(--cyan)", bg: "rgba(79,227,208,0.12)", title: "Looks clean", desc: "No strong phishing indicators triggered. Always verify sender identity independently before acting on any request for credentials." };
    if (score <= 54) return { tier: "MEDIUM RISK", color: "var(--amber)", bg: "rgba(245,166,35,0.14)", title: "Proceed with caution", desc: "Some suspicious patterns were found. Don't click through or enter information — verify through an official channel first." };
    if (score <= 79) return { tier: "HIGH RISK", color: "var(--orange)", bg: "rgba(255,138,91,0.14)", title: "Likely phishing", desc: "Multiple strong indicators triggered together. Treat this as malicious — do not interact, and report it to your security team." };
    return { tier: "CRITICAL", color: "var(--red)", bg: "rgba(255,93,108,0.15)", title: "Confirmed phishing pattern", desc: "This matches the layered profile of an active phishing attempt. Do not click, reply, or download — report and delete." };
  }

  global.WardenEngine = { analyzeURL, analyzeMessage, verdictFor, levenshtein, BRANDS };

})(window);
