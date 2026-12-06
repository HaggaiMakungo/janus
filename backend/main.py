from __future__ import annotations

import os
import re
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.ai_engine import (
    analyze_image_with_ai,
    analyze_text_with_ai,
    validate_flagged_segments,
)
from backend.heuristics import (
    MOBILE_MONEY_PATTERNS,
    URGENCY_PATTERNS,
    check_domain_rdap,
    compute_final_score,
    evaluate_deterministic_signals,
    pick_primary_domain,
)
from backend.privacy import redact_pii, split_into_segments
from backend.schemas import (
    AnalyzeImageResponse,
    AnalyzeRequest,
    AnalyzeResponse,
    FlaggedSegment,
    ImpersonatedBrand,
    SegmentInput,
    SignalItem,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
DEMO_DIR = BASE_DIR / "demo_pages"

load_dotenv(BASE_DIR / ".env", override=True)

RATE_LIMIT_MAX = 30
RATE_LIMIT_WINDOW_SEC = 60.0
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)

ALLOWED_IMAGE_TYPES = {"image/png", "image/jpeg", "image/webp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024

app = FastAPI(
    title="AI Scam Shield",
    description="Privacy-first, hybrid deterministic + AI scam detection API and Web Hub.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _get_shield_token() -> str:
    return os.getenv("SHIELD_API_TOKEN", "promptwars-shield-demo-token").strip()


def _enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    bucket = _RATE_BUCKETS[client_ip]
    while bucket and (now - bucket[0]) > RATE_LIMIT_WINDOW_SEC:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded (max 30 scans per minute). Please wait briefly.",
        )
    bucket.append(now)


def _is_trusted_web_origin(request: Request) -> bool:
    origin_or_ref = request.headers.get("origin") or request.headers.get("referer") or ""
    if not origin_or_ref:
        return False
    parsed_origin = urlparse(origin_or_ref)
    origin_host = (parsed_origin.hostname or "").lower()
    server_host = (request.url.hostname or "").lower()
    if not origin_host:
        return False
    if origin_host == server_host:
        return True
    if origin_host in {"localhost", "127.0.0.1"} and server_host in {"localhost", "127.0.0.1", "testserver"}:
        return True
    if origin_host.endswith(".hf.space") or origin_host.endswith(".onrender.com"):
        return True
    return False


async def verify_auth(
    request: Request,
    x_shield_token: Optional[str] = Header(default=None),
    x_shield_web: Optional[str] = Header(default=None),
) -> None:
    _enforce_rate_limit(request)
    expected = _get_shield_token()
    if x_shield_token is not None:
        if expected and secrets.compare_digest(x_shield_token.strip(), expected):
            return
        raise HTTPException(status_code=401, detail="Invalid X-Shield-Token.")

    if x_shield_web == "1" and _is_trusted_web_origin(request):
        return

    raise HTTPException(
        status_code=401,
        detail="Missing or invalid X-Shield-Token header.",
    )


def _build_offline_flagged_segments(segments: list[SegmentInput]) -> list[FlaggedSegment]:
    flagged: list[FlaggedSegment] = []
    for seg in segments:
        for pattern, desc in MOBILE_MONEY_PATTERNS:
            if re.search(pattern, seg.text, re.IGNORECASE):
                flagged.append(
                    FlaggedSegment(
                        segment_id=seg.id,
                        tactic="Mobile-Money / Payment Lure",
                        explanation=f"Detected pattern: {desc}. Never approve transfers or share PINs/OTPs from unsolicited links.",
                    )
                )
                break
        else:
            for pattern, desc in URGENCY_PATTERNS:
                if re.search(pattern, seg.text, re.IGNORECASE):
                    flagged.append(
                        FlaggedSegment(
                            segment_id=seg.id,
                            tactic="Artificial Urgency",
                            explanation=f"Detected pattern: {desc}. Scammers rush victims so they act before verifying.",
                        )
                    )
                    break
    return flagged


def _infer_impersonated_brand(signals: list[SignalItem], text: str) -> Optional[ImpersonatedBrand]:
    lowered = text.lower() + " " + " ".join(s.detail.lower() for s in signals)
    brand_tips = {
        "paypal": ("PayPal", "Open paypal.com directly in a new tab or use the official PayPal app instead of email links."),
        "airtel": ("Airtel Money", "Dial the official Airtel USSD menu or open the official MyAirtel app directly."),
        "amazon": ("Amazon", "Check Your Orders directly inside the official Amazon app or amazon.com."),
        "mpesa": ("M-Pesa", "Verify your balance only via your official SIM toolkit/M-Pesa app; never share your PIN."),
        "paytm": ("Paytm", "Verify any pending refund or KYC status inside the official Paytm app only."),
    }
    for key, (name, tip) in brand_tips.items():
        if key in lowered:
            return ImpersonatedBrand(name=name, official_verification_tip=tip)
    return None


def _offline_guidance(
    verdict: str,
    signals: list[SignalItem],
    full_text: str,
) -> tuple[str, str, list[str], list[str], Optional[ImpersonatedBrand]]:
    brand = _infer_impersonated_brand(signals, full_text) if verdict != "SAFE" else None
    if verdict == "HIGH_RISK":
        summary_std = (
            f"High-risk indicators detected ({len(signals)} deterministic security signal(s)), "
            "such as link-destination mismatches, lookalike domains, or insecure credential collection."
        )
        summary_simple = (
            "Danger: This looks like a scam trying to trick you into clicking a fake link or sharing private details. "
            "Do not click anything or enter your PIN/password."
        )
        steps = [
            "Do not click links, scan QR codes, or submit passwords, OTPs, or PINs on this page.",
            "If it claims to be from a bank, delivery courier, or mobile-money service, open their official app directly.",
            "Delete or mark the message as spam/phishing.",
        ]
        panic = [
            "Change your account password or mobile-money PIN immediately from the official app on a safe device.",
            "Call your bank or mobile-money provider's official helpline to freeze suspicious transfers.",
            "Enable two-factor authentication (2FA) and monitor recent transactions closely.",
        ]
    elif verdict == "CAUTION":
        summary_std = (
            f"Suspicious social-engineering signals detected ({len(signals)} indicator(s)) without conclusive hard domain proof."
        )
        summary_simple = (
            "Be careful: Some wording here looks pushy or unusual, like a typical scam message. "
            "Double-check with the real company before doing anything."
        )
        steps = [
            "Pause and verify the sender's address or domain carefully before responding.",
            "Check the request independently through an official app or trusted phone number.",
        ]
        panic = [
            "If you shared an OTP or password, change it immediately.",
            "Watch your account activity for any unexpected logins or payment requests.",
        ]
    else:
        summary_std = "No high-risk technical mismatches or strong social-engineering indicators were detected."
        summary_simple = "Looks safe: We didn't spot fake links or classic scam pressure tactics here."
        steps = [
            "Still verify unexpected payment requests through official channels before sending money.",
        ]
        panic = [
            "No urgent action needed unless you notice unauthorized activity on your account.",
        ]
    return summary_std, summary_simple, steps, panic, brand


@app.get("/")
async def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health_check() -> dict[str, object]:
    return {
        "status": "ok",
        "adaption_configured": bool(os.getenv("ADAPTION_API_KEY", "").strip()),
        "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
    }


@app.post("/api/analyze", response_model=AnalyzeResponse, dependencies=[Depends(verify_auth)])
async def analyze_content(payload: AnalyzeRequest) -> AnalyzeResponse:
    redacted_counts = dict(payload.redacted_counts)
    segments: list[SegmentInput] = []

    if payload.segments:
        for seg in payload.segments:
            cleaned_text, counts = redact_pii(seg.text)
            for k, v in counts.items():
                redacted_counts[k] = redacted_counts.get(k, 0) + v
            segments.append(SegmentInput(id=seg.id, text=cleaned_text))
    elif payload.raw_text:
        cleaned_raw, counts = redact_pii(payload.raw_text)
        for k, v in counts.items():
            redacted_counts[k] = redacted_counts.get(k, 0) + v
        segments = split_into_segments(cleaned_raw)

    primary_domain = pick_primary_domain(payload.url, payload.links, segments)
    rdap_info = await check_domain_rdap(primary_domain) if primary_domain else None

    signals, hard_score, soft_score = evaluate_deterministic_signals(
        url=payload.url,
        segments=segments,
        links=payload.links,
        forms=payload.forms,
        rdap=rdap_info,
    )

    llm_result, engine_name = analyze_text_with_ai(
        url=payload.url,
        page_title=payload.page_title,
        segments=segments,
        signals=signals,
    )

    valid_ids = {seg.id for seg in segments}
    full_text = "\n".join(seg.text for seg in segments)

    if llm_result is not None:
        llm_score: Optional[int] = llm_result.risk_score
        final_score, final_verdict = compute_final_score(hard_score, soft_score, llm_score)
        flagged = validate_flagged_segments(llm_result.flagged_segments, valid_ids)
        summary_standard = llm_result.summary_standard
        summary_simple = llm_result.summary_simple
        actionable_steps = llm_result.actionable_steps
        if_already_clicked = llm_result.if_already_clicked
        impersonated_brand = llm_result.impersonated_brand

        # If hard evidence pushed score into HIGH_RISK despite prompt-injection attempting SAFE
        if final_score > llm_score and final_verdict == "HIGH_RISK":
            summary_standard = (
                f"Hard deterministic security evidence overrides AI score ({llm_score} -> {final_score}): "
                + summary_standard
            )
    else:
        llm_score = None
        final_score, final_verdict = compute_final_score(hard_score, soft_score, None)
        flagged = validate_flagged_segments(_build_offline_flagged_segments(segments), valid_ids)
        (
            summary_standard,
            summary_simple,
            actionable_steps,
            if_already_clicked,
            impersonated_brand,
        ) = _offline_guidance(final_verdict, signals, full_text)

    return AnalyzeResponse(
        risk_score=final_score,
        verdict=final_verdict,  # type: ignore[arg-type]
        hard_score=hard_score,
        soft_score=soft_score,
        llm_score=llm_score,
        engine=engine_name,
        summary_standard=summary_standard,
        summary_simple=summary_simple,
        flagged_segments=flagged,
        segments=segments,
        signals=signals,
        rdap=rdap_info,
        redacted_counts=redacted_counts,
        actionable_steps=actionable_steps,
        if_already_clicked=if_already_clicked,
        impersonated_brand=impersonated_brand,
    )


@app.post("/api/analyze-image", response_model=AnalyzeImageResponse, dependencies=[Depends(verify_auth)])
async def analyze_image(file: UploadFile = File(...)) -> AnalyzeImageResponse:
    content_type = (file.content_type or "").lower()
    if content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=400,
            detail="Unsupported image format. Please upload a PNG, JPEG, or WEBP screenshot.",
        )

    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Uploaded image file is empty.")
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=400, detail="Image exceeds 5 MB limit.")

    ai_result, engine_name = analyze_image_with_ai(image_bytes, content_type)
    if ai_result is None:
        has_key = bool(os.getenv("GEMINI_API_KEY", "").strip())
        detail = (
            "Gemini Vision request failed (check GEMINI_MODEL or quota in server logs)."
            if has_key
            else "Screenshot vision analysis requires GEMINI_API_KEY configured on the server."
        )
        raise HTTPException(status_code=503, detail=detail)

    redacted_text, _ = redact_pii(ai_result.extracted_text)
    extracted_segments = split_into_segments(redacted_text)
    signals, hard_score, soft_score = evaluate_deterministic_signals(
        url="",
        segments=extracted_segments,
        links=[],
        forms=[],
        rdap=None,
    )
    final_score, final_verdict = compute_final_score(hard_score, soft_score, ai_result.risk_score)

    return AnalyzeImageResponse(
        extracted_text=redacted_text,
        risk_score=final_score,
        verdict=final_verdict,  # type: ignore[arg-type]
        hard_score=hard_score,
        soft_score=soft_score,
        llm_score=ai_result.risk_score,
        engine=engine_name,
        summary_standard=ai_result.summary_standard,
        summary_simple=ai_result.summary_simple,
        red_flags=ai_result.red_flags,
        signals=signals,
        actionable_steps=ai_result.actionable_steps,
        if_already_clicked=ai_result.if_already_clicked,
        impersonated_brand=ai_result.impersonated_brand,
    )


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

if DEMO_DIR.exists():
    app.mount("/demo", StaticFiles(directory=str(DEMO_DIR)), name="demo")
