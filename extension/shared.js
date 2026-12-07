// Shared by the popup, options page and service worker.
const DEFAULTS = {
  apiUrl: "http://127.0.0.1:8000",
  apiKey: "",
  autoScan: false,       // scan every page you open (sends each URL to your backend)
  saveManualHistory: true // manual scans go to the backend history; auto scans never do
};

const VERDICTS = {
  legitimate: { label: "No warning signs", badge: "OK", color: "#1f7a4d" },
  suspicious: { label: "Suspicious", badge: "WARN", color: "#9a5b00" },
  phishing: { label: "Likely phishing", badge: "BAD", color: "#b3261e" }
};

const CACHE_TTL_MS = 10 * 60 * 1000;

async function getSettings() {
  return { ...DEFAULTS, ...(await chrome.storage.local.get(DEFAULTS)) };
}

function isScannable(url) {
  try {
    const { protocol } = new URL(url);
    return protocol === "http:" || protocol === "https:";
  } catch {
    return false;
  }
}

function withoutFragment(url) {
  const u = new URL(url);
  u.hash = "";
  return u.toString();
}

async function scanUrl(url, { saveHistory = false, useCache = true } = {}) {
  const settings = await getSettings();
  const target = withoutFragment(url);
  const cacheKey = "scan:" + target;

  if (useCache) {
    const hit = (await chrome.storage.session.get(cacheKey))[cacheKey];
    if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.result;
  }

  const body = { url: target, use_threat_intel: true };
  if (!saveHistory) body.save_history = false; // omitted when true: works on an unpatched backend
  const headers = { "Content-Type": "application/json" };
  if (settings.apiKey) headers["X-API-Key"] = settings.apiKey;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  let response;
  try {
    response = await fetch(settings.apiUrl.replace(/\/+$/, "") + "/analyze", {
      method: "POST", headers, body: JSON.stringify(body), signal: controller.signal
    });
  } catch (err) {
    throw new Error(err.name === "AbortError"
      ? "The backend took too long to answer."
      : "Cannot reach the backend. Check the address in Settings and that the API is running.");
  } finally {
    clearTimeout(timer);
  }

  if (!response.ok) {
    let message = "The backend returned an error (" + response.status + ").";
    try {
      const data = await response.json();
      if (data.detail && data.detail.message) message = data.detail.message;
    } catch { /* keep default */ }
    if (response.status === 401) message = "The API key is missing or wrong. Update it in Settings.";
    throw new Error(message);
  }

  const result = await response.json();
  await chrome.storage.session.set({ [cacheKey]: { at: Date.now(), result } });
  return result;
}


// ---- text helpers shared by the popup and the right-click menus ----

function plainMessage(message) {
  if (/probability/i.test(message)) {
    const m = /Prediction:\s*(\w+)/i.exec(message);
    return "The machine-learning model classified this URL as " + (m ? m[1].toLowerCase() : "unclear") + ".";
  }
  return message;
}

// Most serious non-info reason, for short messages such as notifications.
function topReason(result) {
  const order = { high: 0, medium: 1, low: 2 };
  const reasons = (result.reasons || [])
    .filter((r) => r.severity in order)
    .sort((a, b) => order[a.severity] - order[b.severity]);
  if (!reasons.length) return "";
  const text = plainMessage(reasons[0].message);
  return text.length > 140 ? text.slice(0, 137) + "..." : text;
}

// Turns one piece of text into a scannable http(s) URL, or explains what is wrong.
function parsePasted(raw) {
  const text = raw.trim();
  if (!text) return { error: "Paste a link first." };
  if (/\s/.test(text)) return { error: "Paste one link only, without spaces." };

  let candidate = text;
  let note = "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    if (/^(javascript|data|mailto|file|blob|chrome|about|tel):/i.test(candidate)) {
      return { error: "Only http and https links can be checked." };
    }
    candidate = "https://" + candidate;
    note = "No http:// or https:// was given, so it was checked as https://.";
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { error: "That does not look like a valid link." };
  }
  if (!isScannable(parsed.href)) return { error: "Only http and https links can be checked." };
  return { url: candidate, note };
}

function trimLinkEnd(url) {
  let u = url.replace(/[.,;:!?'"\]}>]+$/, "");
  while (u.endsWith(")") && (u.match(/\)/g) || []).length > (u.match(/\(/g) || []).length) {
    u = u.slice(0, -1).replace(/[.,;:!?'"\]}>]+$/, "");
  }
  return u;
}

// For highlighted text: accepts a bare link, or one link inside a sentence.
function extractLink(text) {
  const trimmed = (text || "").trim();
  if (!trimmed) return { error: "Select a link first." };
  if (!/\s/.test(trimmed)) return parsePasted(trimmed);
  const found = trimmed.match(/https?:\/\/[^\s<>"'`]+/gi) || [];
  const urls = [...new Set(found.map(trimLinkEnd))];
  if (urls.length === 0) return { error: "No link found in the selected text. Select just the link." };
  if (urls.length > 1) return { error: "Select one link at a time." };
  return parsePasted(urls[0]);
}
