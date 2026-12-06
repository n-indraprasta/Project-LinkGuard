importScripts("shared.js");

const MENU_ID = "linkguard-scan-link";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: MENU_ID,
    title: "Scan link with LinkGuard",
    contexts: ["link"]
  });
});

function setBadge(tabId, text, color) {
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

// Opt-in: scans each finished page load. Never writes to the shared history.
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url || !isScannable(tab.url)) return;
  const settings = await getSettings();
  if (!settings.autoScan) return;
  try {
    const result = await scanUrl(tab.url, { saveHistory: false });
    const verdict = VERDICTS[result.classification];
    if (verdict) setBadge(tabId, verdict.badge, verdict.color);
  } catch {
    setBadge(tabId, "?", "#5b6675");
  }
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
  const notify = (title, message) =>
    chrome.notifications.create({
      type: "basic", iconUrl: "icons/icon128.png", title, message
    });

  if (!isScannable(info.linkUrl)) {
    notify("LinkGuard", "Only http and https links can be scanned.");
    return;
  }
  try {
    const settings = await getSettings();
    const result = await scanUrl(info.linkUrl, { saveHistory: settings.saveManualHistory });
    const verdict = VERDICTS[result.classification] || { label: result.classification };
    const host = new URL(info.linkUrl).hostname;
    notify(verdict.label + ": " + host, "Risk level: " + String(result.risk_level).toLowerCase() + ". Open the extension on that page for details.");
  } catch (err) {
    notify("LinkGuard could not scan this link", err.message);
  }
});
