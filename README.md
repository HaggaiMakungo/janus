---
title: AI Scam Shield
emoji: 🛡️
colorFrom: indigo
colorTo: red
sdk: docker
app_port: 7860
pinned: false
---

# 🛡️ AI Scam Shield

**Detect, Explain, Prevent, and Empower Everyone.**

AI Scam Shield is a privacy-first, zero-trust scam detection platform built for PromptWars 2026. It pairs a **FastAPI Hybrid Risk Engine** (live web app + API) with a **Manifest V3 Companion Chrome Extension** featuring on-page Grammarly-style X-Ray highlighting.

---

## Architecture

```text
Final Risk Score = max(min(95, Hard_Deterministic_Score), LLM_Score)   [Online]
Final Risk Score = min(95, Hard_Deterministic_Score + min(35, Soft_Score))  [Offline Fallback]
```

1. **Layer 1 — Instant Deterministic Checks (`backend/heuristics.py` & `extension/content.js`):**
   - Link text vs. actual `href` mismatch (e.g., text says `paypal.com`, `href` points elsewhere).
   - Punycode (`xn--`) and mixed-script homoglyph detection.
   - Levenshtein typosquatting against major banks, e-commerce, and mobile-money brands.
   - Insecure `http://` forms requesting passwords, PINs, or OTPs.
   - Capped soft signals (max 30) for urgency/fear, mobile-money/UPI fraud patterns, and suspicious TLDs.
2. **Layer 2 — Cached RDAP Domain Age Lookup:**
   - Queries `https://rdap.org/domain/{domain}` with a 2.5s timeout and 1-hour TTL cache (with safe demo-domain fallback).
3. **Layer 3 — Constrained AI Analysis (`backend/ai_engine.py`):**
   - **Primary:** Adaption Responses API (`qwen3.5-397b` or custom `stack:<slug>`).
   - **Fallback / Multimodal Vision:** Google Gemini (`gemini-2.5-flash`) with strict Pydantic JSON schema.
   - **Offline Fallback:** Deterministic explanations and checklists when API keys or network are unavailable.

---

## 5-Point Security & Anti-Abuse Design

1. **Zero-Privilege Extension (`activeTab` only):** No `<all_urls>` permission; dormant until the user clicks Scan or uses the context menu.
2. **Local PII Reduction:** Emails, phone numbers, card numbers, and PIN/OTP patterns are scrubbed locally before leaving the browser (`[REDACTED_EMAIL]`, etc.).
3. **Hard-Evidence Floor (Anti-Prompt-Injection):** Hidden DOM elements are skipped, untrusted text is wrapped in `<untrusted_page_content>` XML delimiters, and deterministic hard evidence sets a score floor the LLM cannot downgrade.
4. **Indexed Segment Highlighting + Shadow DOM (Zero XSS):** The AI returns `segment_id` indices into locally stored DOM `TextNode` references—blocking hallucinated quotes. Tooltips are built strictly with `textContent` (never `innerHTML`) inside an isolated Shadow DOM.
5. **Protected Backend Endpoint:** Shared `X-Shield-Token` auth header (plus same-origin web header) and per-IP sliding-window rate limiting.

---

## Local Setup

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
# Add ADAPTION_API_KEY and/or GEMINI_API_KEY in .env

uvicorn backend.main:app --host 0.0.0.0 --port 7860 --reload
```

Open `http://localhost:7860` in your browser.
Local demo pages are also served at `/demo/phishing_email.html`, `/demo/prompt_injection_scam.html`, and `/demo/legitimate_email.html`.

---

## Chrome Extension Setup

1. Open `chrome://extensions` in Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. Click the **AI Scam Shield** icon to open the Side Panel.
4. Open **Settings** in the Side Panel to set your Backend URL (e.g. `http://localhost:7860` or your Hugging Face Space URL) and `X-Shield-Token` (matching `SHIELD_API_TOKEN`).
5. Visit any page (or `/demo/prompt_injection_scam.html`) and click **Scan This Page**.

---

## Deploying to Hugging Face Spaces

1. Create a new Space on Hugging Face with **SDK: Docker**.
2. Push this repository to the Space (or connect via GitHub).
3. Add your secrets in **Space Settings → Variables and secrets**:
   - `ADAPTION_API_KEY`
   - `GEMINI_API_KEY`
   - `SHIELD_API_TOKEN` (any strong secret token for your Chrome extension)
4. Once built, the live web app and API are served on port `7860`.
