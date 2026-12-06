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
