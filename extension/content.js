(() => {
  "use strict";

  if (window.__scamShieldContentLoaded) {
    return;
  }
  window.__scamShieldContentLoaded = true;

  const segmentMap = new Map();
  let shadowHost = null;
  let shadowTooltip = null;
  let tooltipTactic = null;
  let tooltipBody = null;

  function unwrapExistingHighlights() {
    const marks = document.querySelectorAll('mark[data-scam-shield="1"]');
    for (const mark of marks) {
      const parent = mark.parentNode;
      if (!parent) continue;
      while (mark.firstChild) {
        parent.insertBefore(mark.firstChild, mark);
      }
      parent.removeChild(mark);
      parent.normalize();
    }
    if (shadowTooltip) {
      shadowTooltip.style.display = "none";
    }
  }

  function isElementHidden(el) {
    let curr = el;
    while (curr && curr.nodeType === Node.ELEMENT_NODE) {
      const tag = curr.tagName;
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") {
        return true;
      }
      const style = window.getComputedStyle(curr);
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        parseFloat(style.opacity || "1") === 0 ||
        parseFloat(style.fontSize || "12") === 0
      ) {
        return true;
      }
      curr = curr.parentElement;
    }
    return false;
  }

  function redactPiiLocal(text) {
    const counts = { email: 0, card: 0, phone: 0, pin_otp: 0 };
    if (!text) return { cleaned: "", counts };

    let cleaned = text.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, () => {
      counts.email += 1;
      return "[REDACTED_EMAIL]";
    });
    cleaned = cleaned.replace(/\b(?:\d[ -]*?){13,19}\b/g, (m) => {
      if (m.replace(/\D/g, "").length < 13) return m;
      counts.card += 1;
      return "[REDACTED_CARD]";
    });
    cleaned = cleaned.replace(/(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\+\d{1,3}[\s.-]?\d{8,12})(?!\w)/g, (m) => {
      if (m.replace(/\D/g, "").length < 10) return m;
      counts.phone += 1;
      return "[REDACTED_PHONE]";
    });
    cleaned = cleaned.replace(/\b(otp|pin|cvv|passcode|verification\s+code)\b(\s*(?:is|:|=|-)?\s*)(\d{4,8})\b/gi, (_, p1, p2) => {
      counts.pin_otp += 1;
      return `${p1}${p2}[REDACTED_PIN]`;
    });

    return { cleaned, counts };
  }

  function extractVisibleSegments() {
    unwrapExistingHighlights();
    segmentMap.clear();

    const segments = [];
    const totalCounts = { email: 0, card: 0, phone: 0, pin_otp: 0 };

    if (!document.body) {
      return { segments, redacted_counts: totalCounts };
    }

    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (!node.parentElement) return NodeFilter.FILTER_REJECT;
        if (node.parentElement.closest("#scam-shield-shadow-host")) {
          return NodeFilter.FILTER_REJECT;
        }
        const tag = node.parentElement.tagName;
        if (["SCRIPT", "STYLE", "NOSCRIPT", "TEXTAREA", "INPUT", "SELECT"].includes(tag)) {
          return NodeFilter.FILTER_REJECT;
        }
        const normalized = (node.nodeValue || "").replace(/\s+/g, " ").trim();
        if (normalized.length < 3) {
          return NodeFilter.FILTER_REJECT;
        }
        if (isElementHidden(node.parentElement)) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });

    let id = 0;
    let node;
    while ((node = walker.nextNode())) {
      if (id >= 120) break;
      const raw = (node.nodeValue || "").replace(/\s+/g, " ").trim();
      const { cleaned, counts } = redactPiiLocal(raw);
      for (const k of Object.keys(counts)) {
        totalCounts[k] += counts[k];
      }
      segmentMap.set(id, node);
      segments.push({ id, text: cleaned });
      id += 1;
    }

    return { segments, redacted_counts: totalCounts };
  }

  function extractLinksAndForms() {
    const links = [];
    for (const a of document.querySelectorAll("a[href]")) {
      if (isElementHidden(a)) continue;
      const text = (a.textContent || "").replace(/\s+/g, " ").trim();
      const href = a.href || a.getAttribute("href") || "";
      if (href && !href.startsWith("javascript:") && !href.startsWith("#")) {
        links.push({ text, href });
      }
      if (links.length >= 80) break;
    }

    const forms = [];
    for (const form of document.querySelectorAll("form")) {
      if (isElementHidden(form)) continue;
      const action = form.getAttribute("action") || window.location.href;
      let hasPasswordOrPin = Boolean(form.querySelector('input[type="password"]'));
      if (!hasPasswordOrPin) {
        const inputs = form.querySelectorAll("input");
        for (const inp of inputs) {
          const hint = `${inp.name || ""} ${inp.id || ""} ${inp.placeholder || ""}`.toLowerCase();
          if (/\b(pin|otp|mpin|passcode|cvv|password)\b/.test(hint)) {
            hasPasswordOrPin = true;
            break;
          }
        }
      }
      forms.push({ action, has_password_or_pin: hasPasswordOrPin });
      if (forms.length >= 25) break;
    }

    return { links, forms };
  }

  function ensureShadowTooltip() {
    if (shadowHost && document.body.contains(shadowHost)) {
      return;
    }
    shadowHost = document.createElement("div");
    shadowHost.id = "scam-shield-shadow-host";
    shadowHost.style.position = "fixed";
    shadowHost.style.zIndex = "2147483647";
    shadowHost.style.pointerEvents = "none";
    shadowHost.style.top = "0";
    shadowHost.style.left = "0";

    const shadow = shadowHost.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = `
      .shield-tip {
        display: none;
        position: fixed;
        max-width: 320px;
        background: #111827;
        color: #f9fafb;
        border: 1px solid #ef4444;
        border-radius: 10px;
        padding: 10px 12px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 12.5px;
        line-height: 1.45;
        box-shadow: 0 12px 28px rgba(0, 0, 0, 0.45);
        pointer-events: none;
      }
      .shield-tip-tactic {
        font-weight: 700;
        color: #fca5a5;
        margin-bottom: 4px;
      }
      .shield-tip-body {
        color: #e5e7eb;
      }
    `;

    shadowTooltip = document.createElement("div");
    shadowTooltip.className = "shield-tip";

    tooltipTactic = document.createElement("div");
    tooltipTactic.className = "shield-tip-tactic";
    tooltipBody = document.createElement("div");
    tooltipBody.className = "shield-tip-body";

    shadowTooltip.appendChild(tooltipTactic);
    shadowTooltip.appendChild(tooltipBody);
    shadow.appendChild(style);
    shadow.appendChild(shadowTooltip);
    document.body.appendChild(shadowHost);
  }

  function showTooltipForElement(el, tactic, explanation) {
    ensureShadowTooltip();
    tooltipTactic.textContent = `🛡️ ${tactic}`;
    tooltipBody.textContent = explanation;
    const rect = el.getBoundingClientRect();
    const top = Math.min(window.innerHeight - 110, Math.max(12, rect.bottom + 8));
    const left = Math.min(window.innerWidth - 336, Math.max(12, rect.left));
    shadowTooltip.style.top = `${top}px`;
    shadowTooltip.style.left = `${left}px`;
    shadowTooltip.style.display = "block";
  }

  function hideTooltip() {
    if (shadowTooltip) {
      shadowTooltip.style.display = "none";
    }
  }

  function applyHighlights(flaggedSegments) {
    unwrapExistingHighlights();
    ensureShadowTooltip();

    let applied = 0;
    for (const item of flaggedSegments || []) {
      const textNode = segmentMap.get(item.segment_id);
      if (!textNode || !textNode.parentNode) continue;

      const mark = document.createElement("mark");
      mark.setAttribute("data-scam-shield", "1");
      mark.style.backgroundColor = "rgba(239, 68, 68, 0.25)";
      mark.style.color = "inherit";
      mark.style.borderBottom = "2px solid #ef4444";
      mark.style.borderRadius = "3px";
      mark.style.padding = "0 2px";
      mark.style.cursor = "help";

      const parent = textNode.parentNode;
      parent.insertBefore(mark, textNode);
      mark.appendChild(textNode);

      mark.addEventListener("mouseenter", () => {
        showTooltipForElement(mark, item.tactic, item.explanation);
      });
      mark.addEventListener("mouseleave", hideTooltip);
      applied += 1;
    }
    return applied;
  }

  function localOfflineAnalyze(payload) {
    const signals = [];
    let hardRaw = 0;
    let softRaw = 0;

    for (const link of payload.links || []) {
      try {
        const hrefHost = new URL(link.href).hostname.toLowerCase();
        const textLower = (link.text || "").toLowerCase();
        if (textLower.includes("paypal.com") && !hrefHost.endsWith("paypal.com")) {
          signals.push({
            code: "LINK_MISMATCH",
            label: "Spoofed link destination",
            detail: `Link shows paypal.com but points to ${hrefHost}.`,
            weight: 75,
            severity: "hard",
          });
          hardRaw += 75;
        }
        if (hrefHost.includes("xn--") || hrefHost.includes("paypa1")) {
          signals.push({
            code: "LOOKALIKE_DOMAIN",
            label: "Lookalike / Punycode domain",
            detail: `Suspicious link domain: ${hrefHost}`,
            weight: 70,
            severity: "hard",
          });
          hardRaw += 70;
        }
      } catch (_) {}
    }

    for (const form of payload.forms || []) {
      if (form.has_password_or_pin && (form.action || "").startsWith("http://")) {
        signals.push({
          code: "INSECURE_CREDENTIAL_FORM",
          label: "Insecure HTTP credential form",
          detail: `Form collects PIN/password over HTTP (${form.action}).`,
          weight: 70,
          severity: "hard",
        });
        hardRaw += 70;
      }
    }

    const flagged = [];
    const urgencyRe = /\b(suspended|within\s+\d+\s+hours?|immediately|final\s+warning|account\s+locked)\b/i;
    const momoRe = /\b(reverse\s+.*transaction|wrong\s+transfer|share\s+.*pin|confirm\s+your\s+pin|claim\s+your\s+bonus|gift\s+card)\b/i;

    for (const seg of payload.segments || []) {
      if (momoRe.test(seg.text)) {
        softRaw += 10;
        flagged.push({
          segment_id: seg.id,
          tactic: "Mobile-Money / Payment Lure (Local)",
          explanation: "Matches known mobile-money/payment social engineering keywords.",
        });
      } else if (urgencyRe.test(seg.text)) {
        softRaw += 10;
        flagged.push({
          segment_id: seg.id,
          tactic: "Artificial Urgency (Local)",
          explanation: "Pressures rapid action before you verify the source.",
        });
      }
    }

    const hardScore = Math.min(95, hardRaw);
    const softScore = Math.min(30, softRaw);
    const riskScore = Math.min(95, hardScore + Math.min(35, softScore));
    const verdict = riskScore >= 70 ? "HIGH_RISK" : riskScore >= 35 ? "CAUTION" : "SAFE";

    return {
      risk_score: riskScore,
      verdict,
      hard_score: hardScore,
      soft_score: softScore,
      llm_score: null,
      engine: "extension_local_offline",
      summary_standard: "Backend unreachable; showing instant local deterministic checks.",
      summary_simple:
        verdict === "SAFE"
          ? "Offline quick check: no obvious scam tricks spotted locally."
          : "Offline quick check: danger signs spotted locally—do not click links or share your PIN.",
      flagged_segments: flagged,
      segments: payload.segments,
      signals,
      rdap: null,
      redacted_counts: payload.redacted_counts,
      actionable_steps: [
        "Verify directly using the official app or website rather than page links.",
      ],
      if_already_clicked: [
        "Change your password or PIN immediately and contact your bank/provider.",
      ],
      impersonated_brand: null,
    };
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || !msg.type) return;

    if (msg.type === "EXTRACT_PAGE_DATA") {
      const { segments, redacted_counts } = extractVisibleSegments();
      const { links, forms } = extractLinksAndForms();
      sendResponse({
        ok: true,
        payload: {
          url: window.location.href,
          page_title: document.title || "",
          segments,
          links,
          forms,
          redacted_counts,
        },
      });
      return true;
    }

    if (msg.type === "APPLY_HIGHLIGHTS") {
      const count = applyHighlights(msg.flagged_segments || []);
      sendResponse({ ok: true, count });
      return true;
    }

    if (msg.type === "LOCAL_OFFLINE_SCAN") {
      const { segments, redacted_counts } = extractVisibleSegments();
      const { links, forms } = extractLinksAndForms();
      const report = localOfflineAnalyze({
        url: window.location.href,
        page_title: document.title || "",
        segments,
        links,
        forms,
        redacted_counts,
      });
      applyHighlights(report.flagged_segments);
      sendResponse({ ok: true, report });
      return true;
    }
  });
})();
