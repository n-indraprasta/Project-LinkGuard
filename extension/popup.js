const view = document.getElementById("view");
const hostEl = document.getElementById("host");
const rescan = document.getElementById("rescan");
let activeTab = null;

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
  box.append(el("p", "notice-title", "Could not scan this page"), el("p", "muted", message));
  show(box);
}

function threatIntelLine(ti) {
  if (!ti || !ti.connected) return "Threat intelligence: not configured";
  if (ti.malicious === true) return "Threat intelligence: listed as malicious";
  if (ti.status === "error") return "Threat intelligence: lookup failed";
  return "Threat intelligence: no match";
}

function plainMessage(message) {
  if (/probability/i.test(message)) {
    const m = /Prediction:\s*(\w+)/i.exec(message);
    return "The machine-learning model classified this URL as " + (m ? m[1].toLowerCase() : "unclear") + ".";
  }
  return message;
}

function render(result) {
  const verdict = VERDICTS[result.classification] || { label: result.classification };
  const band = el("section", "verdict " + result.classification);
  band.append(
    el("p", "verdict-label", verdict.label),
    el("p", "verdict-level", "Risk level: " + String(result.risk_level).toLowerCase())
  );

  const nodes = [band];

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

  if (activeTab && verdict.badge) {
    chrome.action.setBadgeText({ tabId: activeTab.id, text: verdict.badge });
    chrome.action.setBadgeBackgroundColor({ tabId: activeTab.id, color: verdict.color });
  }
}

async function run(force) {
  rescan.hidden = true;
  show(el("p", "muted", "Checking this page…"));
  try {
    const settings = await getSettings();
    const result = await scanUrl(activeTab.url, {
      saveHistory: settings.saveManualHistory, useCache: !force
    });
    render(result);
  } catch (err) {
    renderError(err.message);
  }
  rescan.hidden = false;
}

(async function init() {
  [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!activeTab || !activeTab.url || !isScannable(activeTab.url)) {
    hostEl.textContent = "";
    show(el("p", "muted", "Open a web page (http or https), or right-click a link and choose “Scan link with LinkGuard”."));
    return;
  }
  hostEl.textContent = new URL(activeTab.url).hostname;
  rescan.addEventListener("click", () => run(true));
  run(false);
})();
