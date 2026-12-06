# Janus

**Live Demo:** https://ai-scam-shield-8215.onrender.com

Janus is a scam detection tool built for PromptWars 2026. It pairs a FastAPI web hub with a Manifest V3 Chrome extension to catch phishing emails, mobile-money/UPI traps, and spoofed web pages—and explain what is wrong in plain English instead of just throwing a vague risk score at the user.

Named after the Roman god of gates who looks both ways, Janus checks both deterministic technical evidence and social-engineering language before you click.

## Why it is built this way

Most AI scam checkers are simple prompt wrappers: paste text, ask an LLM if it looks shady, return a paragraph. That breaks down fast in the real world—hidden page text can prompt-inject the model into saying "this site is safe", always-on browser extensions leak private banking/email data to third-party APIs, and LLMs hallucinate quotes that do not exist on the page.

Janus avoids those traps with a few deliberate design choices:

1. **Hard evidence cannot be overridden by the LLM.** Deterministic checks (mismatched link text vs. `href`, Punycode/homoglyphs, typosquatted brand domains, insecure `http://` credential forms, and RDAP domain age) set a score floor. Soft keyword signals are capped at 30 so legitimate marketing emails do not trigger false alarms.
   ```text
   Online:           final_score = max(min(95, hard_score), llm_score)
   Offline fallback: final_score = min(95, hard_score + min(35, soft_score))
   ```
2. **Dormant by default.** The Chrome extension uses `activeTab` and `optional_host_permissions` rather than `<all_urls>`. Nothing is read until you explicitly click Scan or trigger the right-click context menu.
3. **Local PII scrubbing.** Emails, phone numbers, card numbers, and contextual PIN/OTP codes are replaced with placeholders (`[REDACTED_EMAIL]`, `[REDACTED_PIN]`, etc.) in the browser before anything leaves your machine.
4. **Indexed DOM highlighting (zero XSS).** Visible text nodes are walked with a `TreeWalker` (skipping hidden elements used for prompt injection) and sent as a numbered list. The model returns segment indices rather than free-form strings, invalid indices are dropped, and tooltips are rendered with `textContent` inside an isolated Shadow DOM.
5. **Protected API.** Requests require either a shared `X-Shield-Token` header or same-origin web verification, behind a 30 req/min per-IP rate limit.

## What is included

- **Web Hub (`backend/static/`):** Three-column workspace with 1-click scam and safe demos, inline X-Ray phrase highlighting with hover tooltips, a **Simple Mode** toggle for jargon-free explanations, an **I Already Clicked** damage-control checklist, and a **Screenshot Dropzone** for SMS/WhatsApp/UPI screenshots.
- **Hybrid AI Engine (`backend/ai_engine.py`):** Uses an Adaption Inference Stack (`stack/qwen3-5-397b-1`) grounded in a curated scam playbook (`data/scam_playbook.csv`), with Google Gemini (`gemini-3.5-flash-lite`) for multimodal screenshot analysis and text fallback, plus a fully offline deterministic fallback if no API keys or network are available.
- **Chrome Extension (`extension/`):** Manifest V3 Side Panel that highlights suspicious segments directly on the active page using Shadow DOM tooltips.
- **Demo Targets (`demo_pages/`):** Local HTML mockups (PayPal link spoof, Airtel Money prompt-injection page, and a legitimate bookstore receipt) served at `/demo/*` for repeatable testing.

## Project layout

```text
backend/
  main.py            FastAPI server, auth, rate limiting, and static/demo mounts
  heuristics.py      Hard/soft deterministic checks and cached RDAP lookup
  ai_engine.py       Adaption stack + Gemini text/vision clients
  privacy.py         Regex PII scrubber and segment splitter
  schemas.py         Pydantic v2 request and response models
  static/            Vanilla HTML/CSS/JS web hub
extension/           Manifest V3 Chrome extension (Side Panel + Shadow DOM highlighter)
data/                Curated scam_playbook.csv used by the Adaption stack
demo_pages/          Local phishing, prompt-injection, and safe HTML test pages
tests/               Pytest unit and API integration tests
render.yaml          Render blueprint config
```

## Running locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Add your keys to `.env`:

```env
ADAPTION_API_KEY=your_key
ADAPTION_MODEL=stack/qwen3-5-397b-1
GEMINI_API_KEY=your_key
GEMINI_MODEL=gemini-3.5-flash-lite
SHIELD_API_TOKEN=promptwars-shield-demo-token
```

Start the server:

```powershell
uvicorn backend.main:app --host 0.0.0.0 --port 7860 --reload
```

Open `http://localhost:7860` for the web hub, or `http://localhost:7860/health` to verify configured engines.

### Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The test suite covers PII redaction, the anti-hallucination segment filter, hard-evidence floor enforcement against a spoofed LLM score of `0`, soft-signal capping on legitimate receipts, API token auth, and offline deterministic fallback.

## Loading the Chrome extension

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. Click the Janus icon to open the Side Panel, open Settings, and set your **Backend URL** (local or deployed Render origin) and **X-Shield-Token**.
4. Open any page (or `/demo/prompt_injection_scam.html`) and click **Scan This Page**, or right-click anywhere on the page and choose **Scan page with AI Scam Shield**.

## Deploying on Render

Connect this repository to Render as a **Blueprint** (it reads `render.yaml` automatically) or as a Python Web Service with:

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
- **Environment variables:** `ADAPTION_API_KEY`, `ADAPTION_MODEL`, `GEMINI_API_KEY`, `GEMINI_MODEL`, and `SHIELD_API_TOKEN`
