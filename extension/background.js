importScripts("shared.js");

const MENU_LINK = "linkguard-scan-link";
const MENU_SELECTION = "linkguard-scan-selection";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_LINK, title: "Scan link with LinkGuard", contexts: ["link"]
    });
    chrome.contextMenus.create({
      id: MENU_SELECTION, title: "Scan selected link with LinkGuard", contexts: ["selection"]
    });
  });
});

function setBadge(tabId, text, color) {
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

function notify(title, message) {
  chrome.notifications.create({
    type: "basic", iconUrl: "icons/icon128.png", title, message
  });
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
  let url;
  let note = "";

  if (info.menuItemId === MENU_LINK) {
    url = info.linkUrl;
    if (!url || !isScannable(url)) {
      notify("LinkGuard", "Only http and https links can be scanned.");
      return;
    }
  } else if (info.menuItemId === MENU_SELECTION) {
    const parsed = extractLink(info.selectionText || "");
    if (parsed.error) {
      notify("LinkGuard", parsed.error);
      return;
    }
    url = parsed.url;
    note = parsed.note;
  } else {
    return;
  }

  try {
    const settings = await getSettings();
    const result = await scanUrl(url, { saveHistory: settings.saveManualHistory });
    const verdict = VERDICTS[result.classification] || { label: result.classification };
    const reason = topReason(result);
    const message = "Risk level: " + String(result.risk_level).toLowerCase() + "."
      + (reason ? " " + reason : "") + (note ? " " + note : "");
    notify(verdict.label + ": " + new URL(url).hostname, message);
  } catch (err) {
    notify("LinkGuard could not scan this link", err.message);
  }
});
