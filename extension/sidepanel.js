(() => {
  "use strict";

  const DEFAULT_BACKEND_URL = "http://localhost:7860";
  const DEFAULT_TOKEN = "promptwars-shield-demo-token";

  let latestReport = null;
  let selectedShot = null;
  let pendingOrigins = null;

  const settingsToggle = document.getElementById("settings-toggle");
  const settingsDrawer = document.getElementById("settings-drawer");
  const backendUrlInput = document.getElementById("backend-url");
  const shieldTokenInput = document.getElementById("shield-token");
  const saveSettingsBtn = document.getElementById("save-settings-btn");
  const settingsStatus = document.getElementById("settings-status");

  const spTabPage = document.getElementById("sp-tab-page");
  const spTabShot = document.getElementById("sp-tab-shot");
  const spPanelPage = document.getElementById("sp-panel-page");
  const spPanelShot = document.getElementById("sp-panel-shot");

  const scanPageBtn = document.getElementById("scan-page-btn");
  const spDropzone = document.getElementById("sp-dropzone");
  const spFileInput = document.getElementById("sp-file-input");
  const spChooseBtn = document.getElementById("sp-choose-btn");
  const spPreview = document.getElementById("sp-preview");
  const spScanShotBtn = document.getElementById("sp-scan-shot-btn");

  const spLoading = document.getElementById("sp-loading");
  const spError = document.getElementById("sp-error");
  const spGrantBtn = document.getElementById("sp-grant-btn");
  const spReport = document.getElementById("sp-report");
  const spScoreBadge = document.getElementById("sp-score-badge");
  const spVerdict = document.getElementById("sp-verdict");
  const spEngine = document.getElementById("sp-engine");
  const spPrivacyBadge = document.getElementById("sp-privacy-badge");
  const spSimpleToggle = document.getElementById("sp-simple-toggle");
  const spSummary = document.getElementById("sp-summary");
  const spBrandCard = document.getElementById("sp-brand-card");
  const spBrandName = document.getElementById("sp-brand-name");
  const spBrandTip = document.getElementById("sp-brand-tip");
  const spSignals = document.getElementById("sp-signals");
  const spSteps = document.getElementById("sp-steps");
  const spPanicBtn = document.getElementById("sp-panic-btn");
  const spPanicCard = document.getElementById("sp-panic-card");
  const spPanicList = document.getElementById("sp-panic-list");

  async function loadConfig() {
    const stored = await chrome.storage.local.get(["backendUrl", "shieldToken"]);
    return {
      backendUrl: (stored.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, ""),
      shieldToken: stored.shieldToken || DEFAULT_TOKEN,
    };
  }

  loadConfig().then((cfg) => {
    backendUrlInput.value = cfg.backendUrl;
    shieldTokenInput.value = cfg.shieldToken;
  });

  settingsToggle.addEventListener("click", () => {
    settingsDrawer.classList.toggle("hidden");
  });

  saveSettingsBtn.addEventListener("click", async () => {
    await chrome.storage.local.set({
      backendUrl: backendUrlInput.value.trim().replace(/\/+$/, "") || DEFAULT_BACKEND_URL,
      shieldToken: shieldTokenInput.value.trim() || DEFAULT_TOKEN,
    });
    settingsStatus.textContent = "Saved!";
    setTimeout(() => {
      settingsStatus.textContent = "";
    }, 2000);
  });

  function switchTab(mode) {
    const isPage = mode === "page";
    spTabPage.classList.toggle("active", isPage);
    spTabShot.classList.toggle("active", !isPage);
    spPanelPage.classList.toggle("active", isPage);
    spPanelShot.classList.toggle("active", !isPage);
  }

  spTabPage.addEventListener("click", () => switchTab("page"));
  spTabShot.addEventListener("click", () => switchTab("shot"));

  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function showLoading() {
    spError.classList.add("hidden");
    spGrantBtn.classList.add("hidden");
    spReport.classList.add("hidden");
    spLoading.classList.remove("hidden");
  }

  function showError(msg, showGrant = false) {
    spLoading.classList.add("hidden");
    spReport.classList.add("hidden");
    spError.textContent = msg;
    spError.classList.remove("hidden");
    spGrantBtn.classList.toggle("hidden", !showGrant);
  }

  function updateSummary() {
    if (!latestReport) return;
    spSummary.textContent = spSimpleToggle.checked
      ? latestReport.summary_simple
      : latestReport.summary_standard;
  }

  spSimpleToggle.addEventListener("change", updateSummary);
  spPanicBtn.addEventListener("click", () => spPanicCard.classList.toggle("hidden"));

  function renderReport(data) {
    latestReport = data;
    spLoading.classList.add("hidden");
    spError.classList.add("hidden");
    spReport.classList.remove("hidden");

    spScoreBadge.textContent = `${data.risk_score}/100`;
    spScoreBadge.classList.remove("caution", "high");
    if (data.verdict === "HIGH_RISK") {
      spScoreBadge.classList.add("high");
    } else if (data.verdict === "CAUTION") {
      spScoreBadge.classList.add("caution");
    }

    spVerdict.textContent = data.verdict.replace("_", " ");
    spEngine.textContent = `Engine: ${data.engine}`;

    const totalRedacted = Object.values(data.redacted_counts || {}).reduce(
      (acc, v) => acc + (Number(v) || 0),
      0
    );
    if (totalRedacted > 0) {
      spPrivacyBadge.textContent = `🛡️ ${totalRedacted} private detail(s) scrubbed locally before scan`;
      spPrivacyBadge.classList.remove("hidden");
    } else {
      spPrivacyBadge.classList.add("hidden");
    }

    updateSummary();

    if (data.impersonated_brand && data.impersonated_brand.name) {
      spBrandName.textContent = data.impersonated_brand.name;
      spBrandTip.textContent = data.impersonated_brand.official_verification_tip;
      spBrandCard.classList.remove("hidden");
    } else {
      spBrandCard.classList.add("hidden");
    }

    clearChildren(spSignals);
    if (!data.signals || data.signals.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No deterministic red flags detected.";
      spSignals.appendChild(li);
    } else {
      for (const s of data.signals) {
        const li = document.createElement("li");
        li.textContent = `[${s.severity.toUpperCase()} +${s.weight}] ${s.label}: ${s.detail}`;
        spSignals.appendChild(li);
      }
    }

    clearChildren(spSteps);
    for (const step of data.actionable_steps || []) {
      const li = document.createElement("li");
      li.textContent = step;
      spSteps.appendChild(li);
    }

    clearChildren(spPanicList);
    for (const item of data.if_already_clicked || []) {
      const li = document.createElement("li");
      li.textContent = item;
      spPanicList.appendChild(li);
    }
    spPanicCard.classList.add("hidden");
  }

  async function scanActiveTab() {
    showLoading();
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) {
      showError("No active browser tab found.");
      return;
    }

    try {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ["content.js"],
      });
    } catch (err) {
      if (tab.url && /^https?:\/\//i.test(tab.url)) {
        pendingOrigins = [`${new URL(tab.url).origin}/*`];
        showError(
          "Zero-privilege activeTab mode: grant one-time site access below, or right-click the page → 'Scan page with AI Scam Shield'.",
          true
        );
      } else {
        // Without activeTab on this newly-switched tab, Chrome hides tab.url for privacy.
        pendingOrigins = ["https://*/*", "http://*/*"];
        showError(
          "Zero-privilege activeTab mode: right-click anywhere on this page → 'Scan page with AI Scam Shield' to scan with zero permissions, or click below to grant site access.",
          true
        );
      }
      return;
    }

    let extracted;
    try {
      extracted = await chrome.tabs.sendMessage(tab.id, { type: "EXTRACT_PAGE_DATA" });
    } catch (err) {
      showError(`Could not read active tab content: ${err.message}`);
      return;
    }

    if (!extracted || !extracted.ok) {
      showError("Failed to extract page content.");
      return;
    }

    const cfg = await loadConfig();
    try {
      const resp = await fetch(`${cfg.backendUrl}/api/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Shield-Token": cfg.shieldToken,
        },
        body: JSON.stringify(extracted.payload),
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        showError(errData.detail || `Backend returned HTTP ${resp.status}`);
        return;
      }

      const report = await resp.json();
      renderReport(report);
      await chrome.tabs.sendMessage(tab.id, {
        type: "APPLY_HIGHLIGHTS",
        flagged_segments: report.flagged_segments || [],
      });
    } catch (_) {
      // Offline fallback: run deterministic local check inside content.js
      try {
        const localRes = await chrome.tabs.sendMessage(tab.id, {
          type: "LOCAL_OFFLINE_SCAN",
        });
        if (localRes && localRes.ok) {
          renderReport(localRes.report);
          return;
        }
      } catch (innerErr) {
        showError(`Backend unreachable and local scan failed: ${innerErr.message}`);
        return;
      }
      showError("Backend unreachable.");
    }
  }

  scanPageBtn.addEventListener("click", scanActiveTab);

  spGrantBtn.addEventListener("click", async () => {
    if (!pendingOrigins || pendingOrigins.length === 0) return;
    try {
      const granted = await chrome.permissions.request({ origins: pendingOrigins });
      if (granted) {
        spGrantBtn.classList.add("hidden");
        scanActiveTab();
      } else {
        showError("Permission was not granted. You can also right-click the page → 'Scan page with AI Scam Shield'.");
      }
    } catch (err) {
      showError(`Permission request failed: ${err.message}`);
    }
  });

  // Listen for context menu trigger even when Side Panel is already open
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "TRIGGER_SCAN") {
      chrome.storage.local.remove(["pendingAutoScanTabId", "pendingAutoScanTs"]).catch(() => {});
      scanActiveTab();
    }
  });

  // Auto-trigger if opened from context menu
  chrome.storage.local.get(["pendingAutoScanTabId"]).then(async (res) => {
    if (res && res.pendingAutoScanTabId) {
      await chrome.storage.local.remove("pendingAutoScanTabId");
      scanActiveTab();
    }
  });

  function selectShot(file) {
    if (!file) return;
    selectedShot = file;
    const reader = new FileReader();
    reader.onload = () => {
      spPreview.src = String(reader.result || "");
      spPreview.classList.remove("hidden");
      spScanShotBtn.classList.remove("hidden");
    };
    reader.readAsDataURL(file);
  }

  spChooseBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    spFileInput.click();
  });
  spDropzone.addEventListener("click", () => spFileInput.click());
  spFileInput.addEventListener("change", () => {
    if (spFileInput.files && spFileInput.files[0]) {
      selectShot(spFileInput.files[0]);
    }
  });

  spScanShotBtn.addEventListener("click", async () => {
    if (!selectedShot) return;
    showLoading();
    const cfg = await loadConfig();
    const formData = new FormData();
    formData.append("file", selectedShot);
    try {
      const resp = await fetch(`${cfg.backendUrl}/api/analyze-image`, {
        method: "POST",
        headers: {
          "X-Shield-Token": cfg.shieldToken,
        },
        body: formData,
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.detail || `HTTP ${resp.status}`);
        return;
      }
      renderReport(data);
    } catch (err) {
      showError(`Screenshot upload failed: ${err.message}`);
    }
  });
})();
