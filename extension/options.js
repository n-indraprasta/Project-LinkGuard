const $ = (id) => document.getElementById(id);
const status = $("status");

function say(text, bad) {
  status.textContent = text;
  status.className = bad ? "bad" : "good";
}

async function load() {
  const s = await getSettings();
  $("apiUrl").value = s.apiUrl;
  $("apiKey").value = s.apiKey;
  $("autoScan").checked = s.autoScan;
  $("saveManualHistory").checked = s.saveManualHistory;
}

function readForm() {
  return {
    apiUrl: $("apiUrl").value.trim().replace(/\/+$/, ""),
    apiKey: $("apiKey").value.trim(),
    autoScan: $("autoScan").checked,
    saveManualHistory: $("saveManualHistory").checked
  };
}

async function ensurePermission(apiUrl) {
  const origin = new URL(apiUrl).origin;
  return chrome.permissions.request({ origins: [origin + "/*"] });
}

$("save").addEventListener("click", async () => {
  const values = readForm();
  try {
    new URL(values.apiUrl);
  } catch {
    say("Enter a full address such as https://api.example.com", true);
    return;
  }
  if (!(await ensurePermission(values.apiUrl))) {
    say("Chrome needs permission to contact that address. Settings were not saved.", true);
    return;
  }
  await chrome.storage.local.set(values);
  say("Settings saved.");
});

$("test").addEventListener("click", async () => {
  const values = readForm();
  try {
    if (!(await ensurePermission(values.apiUrl))) {
      say("Chrome needs permission to contact that address.", true);
      return;
    }
    const response = await fetch(values.apiUrl + "/health");
    const data = await response.json();
    const model = data.model && data.model.available ? "model loaded" : "model NOT loaded";
    say("Connected: " + data.status + ", " + model + ".", !(data.model && data.model.available));
  } catch {
    say("Cannot reach the backend at that address.", true);
  }
});

load();
