const MENU_ID = "scan-with-ai-scam-shield";

chrome.runtime.onInstalled.addListener(() => {
  if (chrome.sidePanel && chrome.sidePanel.setPanelBehavior) {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
  chrome.contextMenus.create({
    id: MENU_ID,
    title: "Scan page with AI Scam Shield",
    contexts: ["page", "selection", "link"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID || !tab || !tab.id) return;
  try {
    if (chrome.sidePanel && chrome.sidePanel.open) {
      await chrome.sidePanel.open({ tabId: tab.id });
    }
    await chrome.storage.local.set({
      pendingAutoScanTabId: tab.id,
      pendingAutoScanTs: Date.now(),
    });
    chrome.runtime.sendMessage({ type: "TRIGGER_SCAN", tabId: tab.id }).catch(() => {});
  } catch (err) {
    console.warn("Failed to open side panel from context menu:", err);
  }
});
