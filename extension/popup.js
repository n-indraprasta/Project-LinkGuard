const view = document.getElementById("view");
const hostEl = document.getElementById("host");
const rescan = document.getElementById("rescan");
const backToTab = document.getElementById("back-to-tab");
const form = document.getElementById("paste-form");
const input = document.getElementById("paste-url");
const hint = document.getElementById("paste-hint");
const DEFAULT_HINT = "The link is checked as text and is never opened.";
let activeTab = null;
let target = null; // { url, source: "tab" | "paste", note }

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // textContent only: reasons can contain URL text
  return node;
}

function show(...nodes) {
  view.replaceChildren(...nodes);
}

function renderError(message) {
  const box = el("div", "notice");
  const what = target && target.source === "paste" ? "this link" : "this page";
  box.append(el("p", "notice-title", "Could not check " + what), el("p", "muted", message));
  show(box);
}

function threatIntelLine(ti) {
  if (!ti || !ti.connected) return "Threat intelligence: not configured";
  if (ti.malicious === true) return "Threat intelligence: listed as malicious";
  if (ti.status === "error") return "Threat intelligence: lookup failed";
  return "Threat intelligence: no match";
}

function targetBlock() {
  const box = el("div", "target");
  box.append(el("span", "target-label", target.source === "paste" ? "Pasted link" : "This page"));
  const url = el("span", "target-url", target.url);
  url.title = target.url;
  box.append(url);
  if (target.note) box.append(el("p", "muted small", target.note));
  return box;
}

function render(result) {
  const verdict = VERDICTS[result.classification] || { label: result.classification };
  const band = el("section", "verdict " + result.classification);
  band.append(
    el("p", "verdict-label", verdict.label),
    el("p", "verdict-level", "Risk level: " + String(result.risk_level).toLowerCase())
  );

  const nodes = [targetBlock(), band];

  if (result.degraded) {
    nodes.push(el("p", "notice", "The ML model is unavailable, so this result uses rules only."));
  }

  const order = { high: 0, medium: 1, low: 2, info: 3 };
  const sorted = [...(result.reasons || [])].sort(
    (a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4)
  );
  let mainReasons = sorted.filter((r) => r.severity !== "info").slice(0, 5);
  if (!mainReasons.length) mainReasons = sorted.slice(0, 2);
  const extraReasons = sorted.filter((r) => !mainReasons.includes(r));

  const reasonList = (items) => {
    const list = el("ul", "reasons");
    for (const r of items) {
      const li = el("li");
      li.append(el("span", "sev " + r.severity, r.severity), el("span", "msg", plainMessage(r.message)));
      list.append(li);
    }
    return list;
  };

  if (mainReasons.length) nodes.push(el("h2", "", "Why"), reasonList(mainReasons));

  const advice = result.recommendations || [];
  if (advice.length) {
    nodes.push(el("h2", "", "What to do"), el("p", "", advice[0]));
  }

  const more = [];
  if (extraReasons.length) more.push(reasonList(extraReasons));
  for (const a of advice.slice(1)) more.push(el("p", "muted small", a));
  if (more.length) {
    const details = el("details");
    details.append(el("summary", "", "More details"), ...more);
    nodes.push(details);
  }

  nodes.push(el("p", "muted small", threatIntelLine(result.threat_intel)));
  nodes.push(el("p", "muted small", result.disclaimer || "LinkGuard is decision support, not a guarantee."));
  show(...nodes);

  if (target.source === "tab" && activeTab && verdict.badge) {
    chrome.action.setBadgeText({ tabId: activeTab.id, text: verdict.badge });
    chrome.action.setBadgeBackgroundColor({ tabId: activeTab.id, color: verdict.color });
  }
}

function updateFooter() {
  hostEl.textContent = target ? new URL(target.url).hostname : "";
  backToTab.hidden = !(target && target.source === "paste" && tabIsScannable());
}

function tabIsScannable() {
  return Boolean(activeTab && activeTab.url && isScannable(activeTab.url));
}

async function run(force) {
  rescan.hidden = true;
  updateFooter();
  show(el("p", "muted", target.source === "paste" ? "Checking the link…" : "Checking this page…"));
  try {
    const settings = await getSettings();
    const fromTab = target.source === "tab";
    const result = await scanUrl(target.url, {
      saveHistory: settings.saveManualHistory,
      useCache: fromTab && !force // pasted links are always scanned fresh
    });
    render(result);
  } catch (err) {
    renderError(err.message);
  }
  rescan.hidden = false;
}

function checkTab() {
  target = { url: activeTab.url, source: "tab", note: "" };
  run(false);
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const parsed = parsePasted(input.value);
  if (parsed.error) {
    hint.textContent = parsed.error;
    hint.className = "small bad";
    input.focus();
    return;
  }
  hint.textContent = DEFAULT_HINT;
  hint.className = "small muted";
  target = { url: parsed.url, source: "paste", note: parsed.note };
  run(true);
});

rescan.addEventListener("click", () => { if (target) run(true); });
backToTab.addEventListener("click", () => { if (tabIsScannable()) checkTab(); });

(async function init() {
  hint.textContent = DEFAULT_HINT;
  [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tabIsScannable()) {
    show(el("p", "muted", "Paste a link above to check it. You can also right-click any link on a page and choose “Scan link with LinkGuard”."));
    return;
  }
  checkTab();
})();
