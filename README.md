# 🛡️ AI Scam Shield

**Detect, Explain, Prevent, and Empower Everyone.**

AI Scam Shield is a privacy-first, zero-trust scam detection platform built for **PromptWars 2026**. It pairs a **FastAPI Live Web Hub & Hybrid Risk Engine** with a **Manifest V3 Companion Chrome Extension** featuring on-page Grammarly-style X-Ray highlighting.

---

## Key Features

- **Hybrid Deterministic + AI Risk Engine:** Combines instant local/backend security checks (link-destination spoofing, Punycode/homoglyphs, Levenshtein typosquatting, insecure `http://` credential forms, cached RDAP domain age) with social-engineering analysis via **Adaption** (`qwen3.5-397b`) and **Google Gemini** (`gemini-3.5-flash-lite`).
- **In-Page X-Ray Highlighting (Web Hub & Chrome Extension):** Highlights manipulative phrases directly in the DOM and displays hover/click tooltips explaining the psychological tactic (e.g., *Artificial Urgency*, *Mobile-Money / UPI Lure*, *Credential Harvesting*).
- **Screenshot Dropzone (Multimodal Vision):** Drag-and-drop SMS, WhatsApp, or payment screenshots for instant OCR, PII redaction, and scam analysis via Gemini Vision.
- **Simple Mode (No Jargon):** One-click toggle that translates technical security findings into plain, accessible language for non-technical users.
- **Actionable Prevention & Emergency Panic Checklist:** Surfaces verified brand-checking tips and an **"I Already Clicked / Replied"** damage-control checklist.
- **Offline Deterministic Fallback:** Works even without external AI keys or when the backend is unreachable.

---

## Hybrid Scoring & Anti-Injection Architecture

```text
Online:           final_score = max(min(95, hard_deterministic_score), llm_score)
Offline Fallback: final_score = min(95, hard_deterministic_score + min(35, soft_score))
```

1. **Zero-Privilege Extension (`activeTab` + `optional_host_permissions`):** No `<all_urls>` at install time; dormant until the user clicks **Scan This Page** or uses the context menu.
2. **Local PII Reduction:** Emails, phone numbers, card numbers, and contextual PIN/OTP codes are scrubbed locally (`[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_CARD]`, `[REDACTED_PIN]`) before AI inspection.
3. **Hard-Evidence Floor (Prompt-Injection Defense):** Hidden DOM elements (`display: none`, `visibility: hidden`, `opacity: 0`, `font-size: 0`) are skipped, untrusted content is wrapped in `<untrusted_page_content>` XML delimiters, and deterministic hard evidence sets a score floor the LLM cannot downgrade.
4. **Indexed Segment Highlighting + Shadow DOM (Zero XSS):** The AI returns `segment_id` indices into locally stored DOM `TextNode` references—blocking hallucinated quotes. Tooltips are built strictly with `textContent` (never `innerHTML`) inside an isolated Shadow DOM.
5. **Protected Backend:** Enforces `X-Shield-Token` (or same-origin `X-Shield-Web` header) and a 30 req/min per-IP sliding-window rate limit.

---

## Project Structure

```text
├── backend/
│   ├── main.py              # FastAPI app (Web Hub + /api/analyze + /api/analyze-image + /health)
│   ├── heuristics.py        # Hard/soft deterministic checks + cached RDAP domain-age lookup
│   ├── ai_engine.py         # Adaption Responses API + Gemini Flash fallback & Vision
│   ├── privacy.py           # Local-style PII scrubber & segment splitter
│   ├── schemas.py           # Strict Pydantic v2 request/response schemas
│   └── static/              # Live Web Hub (Vanilla HTML/CSS/JS, zero-XSS DOM rendering)
├── extension/               # Manifest V3 Chrome Extension (activeTab, Shadow DOM tooltips)
├── demo_pages/              # Local HTML demo targets (phishing, prompt-injection, safe receipt)
├── tests/                   # Pytest unit & API integration tests
├── render.yaml              # Render Blueprint configuration
├── Dockerfile               # Container configuration (port 7860)
└── requirements.txt
```

---

## Local Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
# Add ADAPTION_API_KEY and/or GEMINI_API_KEY in .env

uvicorn backend.main:app --host 0.0.0.0 --port 7860 --reload
```

- **Live Web Hub:** `http://localhost:7860`
- **Health Check:** `http://localhost:7860/health`
- **Demo HTML Pages:** `/demo/phishing_email.html`, `/demo/prompt_injection_scam.html`, `/demo/legitimate_email.html`

### Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Chrome Extension Setup

1. Open `chrome://extensions` in Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. Click the **AI Scam Shield** icon to open the Side Panel.
4. Click **⚙️** to set your **Backend URL** (e.g., `http://localhost:7860` or your deployed Render URL) and **X-Shield-Token** (matching `SHIELD_API_TOKEN`).
5. Visit any page (or `/demo/prompt_injection_scam.html`) and click **Scan This Page**.

---

## Deploying on Render (Free Tier)

1. Go to [Render Dashboard](https://dashboard.render.com) → **New + → Blueprint** and connect this repository.
2. Render reads `render.yaml` automatically (`pip install -r requirements.txt` and `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`).
3. Set `ADAPTION_API_KEY`, `GEMINI_API_KEY`, and `SHIELD_API_TOKEN` when prompted.
