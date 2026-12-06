const SUSPICIOUS_KEYWORDS = [
  "login", "verify", "update", "secure", "account", "banking",
  "confirm", "suspended", "urgent", "free", "bonus", "signin",
  "password", "wallet", "kyc", "invoice", "refund"
];

const SHORTENERS = [
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy"
];

const RISKY_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip"];

// Protected legitimate domains for Typosquatting & Brand Impersonation detection
const PROTECTED_DOMAINS = [
  "youtube.com", "google.com", "facebook.com", "instagram.com", "whatsapp.com",
  "amazon.com", "amazon.in", "flipkart.com", "paypal.com", "microsoft.com",
  "apple.com", "netflix.com", "linkedin.com", "github.com", "twitter.com",
  "x.com", "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
  "axisbank.com", "paytm.com", "phonepe.com", "irctc.co.in", "wikipedia.org"
];

let lastReportData = null;

function switchTab(mode) {
  document.getElementById("tabUrl").classList.toggle("active", mode === "url");
  document.getElementById("tabEmail").classList.toggle("active", mode === "email");
  document.getElementById("panelUrl").classList.toggle("hidden", mode !== "url");
  document.getElementById("panelEmail").classList.toggle("hidden", mode !== "email");
  document.getElementById("resultBox").style.display = "none";
}

function loadSampleUrl(type) {
  const input = document.getElementById("urlInput");
  if (type === "safe") {
    input.value = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
  } else if (type === "typo") {
    input.value = "https://www.youtupe.com/watch?v=dQw4w9WgXcQ";
  } else {
    input.value = "http://192.168.1.50/secure-login/verify-kyc-account@update-portal.xyz";
  }
}

function loadSampleEmail(type) {
  document.getElementById("emailInput").value =
    type === "safe"
      ? "Hi team, please find the meeting notes attached for tomorrow's review session at 10 AM."
      : "URGENT: Your bank account has been suspended due to unusual activity! Verify your account within 24 hours by clicking here: http://bit.ly/verify-bank-kyc-login";
}

function isIpAddress(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function getRootDomain(host) {
  const clean = host.replace(/^www\./, "");
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join(".");
  if (["co.in", "org.in", "gov.in", "ac.in", "co.uk"].includes(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function levenshtein(a, b) {
  const matrix = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 0; j <= b.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }
  return matrix[a.length][b.length];
}

function normalizeLookalike(str) {
  return str
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/@/g, "a")
    .replace(/rn/g, "m");
}

function checkTyposquatting(host) {
  const root = getRootDomain(host);
  if (PROTECTED_DOMAINS.includes(root)) {
    return { isLegitOfficial: true };
  }

  const rootName = root.split(".")[0];
  const normRootName = normalizeLookalike(rootName);

  for (const official of PROTECTED_DOMAINS) {
    const officialName = official.split(".")[0];
    if (officialName.length < 4) continue;

    const dist = levenshtein(rootName, officialName);
    const normDist = levenshtein(normRootName, officialName);

    if ((dist > 0 && dist <= 2) || (normDist >= 0 && normDist <= 1 && root !== official)) {
      return {
        isTypo: true,
        targetBrand: official,
        reason: `Typosquatting / Lookalike domain detected — closely mimics '${official}' (+60)`
      };
    }

    if (root !== official && root.includes(officialName)) {
      return {
        isSpoof: true,
        targetBrand: official,
        reason: `Brand impersonation detected — unauthorized use of '${officialName}' in domain (+45)`
      };
    }
  }

  return { isLegitOfficial: false };
}

function analyzeUrlLogic(rawUrl) {
  let url = rawUrl.trim();
  if (!url) return null;
  if (!/^https?:\/\//i.test(url)) {
    url = "https://" + url;
  }

  let parsed;
  try {
    parsed = new URL(url);
  } catch (e) {
    return {
      input_url: rawUrl,
      domain: "Invalid URL format",
      risk_score: 75,
      verdict: "HIGH RISK (Malformed URL)",
      indicators: ["URL syntax is malformed or obfuscated (+75)"]
    };
  }

  const host = parsed.hostname.toLowerCase();
  const fullLower = url.toLowerCase();
  let score = 0;
  const reasons = [];

  const brandCheck = checkTyposquatting(host);
  if (brandCheck.isTypo) {
    score += 60;
    reasons.push(brandCheck.reason);
  } else if (brandCheck.isSpoof) {
    score += 45;
    reasons.push(brandCheck.reason);
  }

  if (parsed.protocol !== "https:") {
    score += 15;
    reasons.push("Insecure HTTP protocol used instead of HTTPS (+15)");
  }

  if (isIpAddress(host)) {
    score += 30;
    reasons.push("Host is a raw IPv4 address instead of a registered domain (+30)");
  }

  if (url.includes("@")) {
    score += 25;
    reasons.push("Contains '@' symbol used to mask the true destination host (+25)");
  }

  if (url.length > 85 && !brandCheck.isLegitOfficial) {
    score += 15;
    reasons.push(`Unusually long URL (${url.length} characters) (+15)`);
  }

  const parts = host.split(".").filter(Boolean);
  if (parts.length > 4) {
    score += 15;
    reasons.push(`Excessive subdomain depth (${parts.length} levels) (+15)`);
  }

  if ((host.match(/-/g) || []).length >= 2) {
    score += 10;
    reasons.push("Multiple hyphens detected in domain name (+10)");
  }

  if (SHORTENERS.some(s => host === s || host.endsWith("." + s))) {
    score += 20;
    reasons.push("Uses a URL shortening service hiding the target (+20)");
  }

  if (RISKY_TLDS.some(tld => host.endsWith(tld))) {
    score += 15;
    reasons.push("Uses a high-risk top-level domain (TLD) (+15)");
  }

  const matchedKw = SUSPICIOUS_KEYWORDS.filter(kw => fullLower.includes(kw));
  if (matchedKw.length > 0 && !brandCheck.isLegitOfficial) {
    const pts = Math.min(25, matchedKw.length * 8);
    score += pts;
    reasons.push(`Phishing keywords detected: ${matchedKw.join(", ")} (+${pts})`);
  }

  if (host.includes("xn--")) {
    score += 25;
    reasons.push("Punycode ('xn--') detected — possible IDN homograph attack (+25)");
  }

  if (brandCheck.isLegitOfficial && reasons.length === 0) {
    reasons.push(`Verified official domain (${getRootDomain(host)}) — No threats detected`);
  }

  const finalScore = Math.min(100, score);
  let verdict = "LOW RISK (Appears Safe)";
  if (finalScore >= 60) verdict = "HIGH RISK (Likely Phishing)";
  else if (finalScore >= 30) verdict = "MEDIUM RISK (Suspicious)";

  return {
    type: "URL Scan",
    input_url: url,
    domain: host,
    protocol: parsed.protocol.replace(":", "").toUpperCase(),
    risk_score: finalScore,
    verdict,
    indicators: reasons.length ? reasons : ["No strong phishing indicators detected"]
  };
}

// Helper for minimum 2-second buffer with button spinner
function startScanBuffer(btn, loadingText, callback) {
  const originalHTML = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span><span>${loadingText}</span>`;
  document.getElementById("resultBox").style.display = "none";

  setTimeout(() => {
    btn.disabled = false;
    btn.innerHTML = originalHTML;
    callback();
  }, 2000);
}

function runUrlScan() {
  const val = document.getElementById("urlInput").value;
  if (!val.trim()) return alert("Please enter a URL first.");

  const btn = document.querySelector("#panelUrl .btn-primary");
  startScanBuffer(btn, "Scanning...", () => {
    const res = analyzeUrlLogic(val);
    lastReportData = { timestamp: new Date().toISOString(), ...res };

    renderResult(res.risk_score, res.verdict, [
      { label: "Target Domain", value: res.domain },
      { label: "Protocol", value: res.protocol || "N/A" }
    ], res.indicators);
  });
}

function runEmailScan() {
  const text = document.getElementById("emailInput").value.trim();
  if (!text) return alert("Please paste email or message text first.");

  const btn = document.querySelector("#panelEmail .btn-primary");
  startScanBuffer(btn, "Analyzing...", () => {
    const lower = text.toLowerCase();
    const urgencyPhrases = [
      "immediately", "within 24 hours", "account suspended", "verify your account",
      "click here", "unusual activity", "reset your password", "claim your prize", "urgent"
    ];

    const foundPhrases = urgencyPhrases.filter(p => lower.includes(p));
    const urls = text.match(/(https?:\/\/\S+|www\.\S+)/gi) || [];
    const urlResults = urls.map(u => analyzeUrlLogic(u));

    const textScore = Math.min(50, foundPhrases.length * 15);
    const maxUrlScore = urlResults.reduce((max, r) => Math.max(max, r.risk_score), 0);
    const combinedScore = Math.min(100, Math.round(textScore * 0.6 + maxUrlScore * 0.7));

    let verdict = "LOW RISK MESSAGE";
    if (combinedScore >= 60) verdict = "HIGH RISK PHISHING MESSAGE";
    else if (combinedScore >= 30) verdict = "SUSPICIOUS MESSAGE";

    const indicators = [];
    if (foundPhrases.length) {
      indicators.push(`Social-engineering urgency triggers: "${foundPhrases.join('", "')}"`);
    }
    urlResults.forEach(ur => {
      indicators.push(`Embedded link (${ur.domain}) scored ${ur.risk_score}/100 — ${ur.verdict}`);
    });
    if (!indicators.length) {
      indicators.push("No urgency triggers or suspicious links detected in text.");
    }

    lastReportData = {
      timestamp: new Date().toISOString(),
      type: "Email/SMS Analysis",
      extracted_urls: urls.length,
      urgency_triggers: foundPhrases,
      risk_score: combinedScore,
      verdict,
      indicators
    };

    renderResult(combinedScore, verdict, [
      { label: "Embedded URLs", value: urls.length.toString() },
      { label: "Urgency Triggers", value: foundPhrases.length.toString() }
    ], indicators);
  });
}

function renderResult(score, verdict, metaItems, indicators) {
  const box = document.getElementById("resultBox");
  const scoreText = document.getElementById("scoreText");
  const badge = document.getElementById("verdictBadge");
  const fill = document.getElementById("meterFill");
  const metaGrid = document.getElementById("metaGrid");
  const list = document.getElementById("indicatorsList");

  box.style.display = "block";
  scoreText.textContent = `${score} / 100`;
  badge.textContent = verdict;
  fill.style.width = `${score}%`;

  let color = "var(--safe)";
  let bgTint = "rgba(16, 185, 129, 0.15)";
  if (score >= 60) {
    color = "var(--danger)";
    bgTint = "rgba(239, 68, 68, 0.15)";
  } else if (score >= 30) {
    color = "var(--warn)";
    bgTint = "rgba(245, 158, 11, 0.15)";
  }

  fill.style.backgroundColor = color;
  badge.style.color = color;
  badge.style.backgroundColor = bgTint;
  badge.style.border = `1px solid ${color}`;

  metaGrid.innerHTML = metaItems.map(m => `
    <div class="meta-item">
      <div class="meta-label">${m.label}</div>
      <div class="meta-value">${m.value}</div>
    </div>
  `).join("");

  list.innerHTML = indicators.map(ind => `<li>${ind}</li>`).join("");
}

function downloadReport() {
  if (!lastReportData) return;
  const blob = new Blob([JSON.stringify(lastReportData, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "threatsense_scan_report.json";
  a.click();
}