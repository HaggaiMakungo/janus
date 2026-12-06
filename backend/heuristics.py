from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx

from backend.schemas import FormInput, LinkInput, RdapInfo, SegmentInput, SignalItem

TOP_BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk"),
    "google": ("google.com", "accounts.google.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "fedex": ("fedex.com",),
    "airtel": ("airtel.in", "airtel.com"),
    "mpesa": ("safaricom.co.ke", "m-pesa.com"),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "whatsapp": ("whatsapp.com",),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "chase": ("chase.com",),
    "flipkart": ("flipkart.com",),
    "binance": ("binance.com",),
}

# Shorter brand aliases checked for explicit link-text vs href mismatches
LINK_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    **TOP_BRANDS,
    "dhl": ("dhl.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".gq",
    ".work",
    ".buzz",
    ".loan",
}

URGENCY_PATTERNS: list[tuple[str, str]] = [
    (r"\bsuspend(?:ed|sion)?\s+(?:in|within)\b", "Account suspension deadline"),
    (r"\bwithin\s+\d+\s+(?:hour|hours|hr|hrs|minute|minutes)\b", "Short artificial countdown"),
    (r"\bimmediately\b", "Immediate action pressure"),
    (r"\baccount\s+(?:locked|blocked|restricted|disabled)\b", "Account lockout threat"),
    (r"\bfinal\s+(?:warning|notice|reminder)\b", "Final warning intimidation"),
    (r"\bunauthorized\s+(?:login|access|activity|transaction)\b", "Fear-inducing security alert"),
    (r"\blegal\s+action\b", "Legal threat intimidation"),
]

MOBILE_MONEY_PATTERNS: list[tuple[str, str]] = [
    (r"\breverse\s+(?:the\s+)?(?:pending\s+)?(?:transaction|transfer)\b", "Fake reversal lure"),
    (r"\bwrong\s+transfer\b", "Wrong-transfer social engineering"),
    (r"\b(?:share|enter|confirm|verify)\s+(?:your\s+)?(?:pin|otp|mpin|upi\s*pin)\b", "Credential / PIN harvesting"),
    (r"\bussd\b|\*\d{2,3}[*#]", "Suspicious USSD dial code"),
    (r"\bclaim\s+(?:your\s+)?(?:bonus|reward|prize|cashback)\b", "Fake reward or bonus bait"),
    (r"\bkyc\s+(?:expired|pending|suspended|update)\b", "Fake KYC update scam"),
    (r"\brefund\s+link\b", "Fake refund link trap"),
    (r"\bagent\s+verification\b", "Fake mobile-money agent claim"),
    (r"\bcollect\s+request\b", "UPI collect-request deception"),
    (r"\bgift\s+card\b", "Untraceable gift-card payment request"),
]

DOMAIN_IN_TEXT_RE = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE)
MIXED_SCRIPT_RE = re.compile(r"[\u0400-\u04FF\u0370-\u03FF]")
URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

_RDAP_CACHE: dict[str, tuple[float, Optional[RdapInfo]]] = {}
_RDAP_TTL_SECONDS = 3600.0

DEMO_RDAP_FALLBACK: dict[str, RdapInfo] = {
    "paypa1-account-alert.top": RdapInfo(
        domain="paypa1-account-alert.top",
        age_days=3,
        registered_at="2026-12-03T00:00:00Z",
        source="demo_fallback",
    ),
    "secure-airtel-verify.xyz": RdapInfo(
        domain="secure-airtel-verify.xyz",
        age_days=5,
        registered_at="2026-12-01T00:00:00Z",
        source="demo_fallback",
    ),
    "claim-amazon-bonus.click": RdapInfo(
        domain="claim-amazon-bonus.click",
        age_days=2,
        registered_at="2026-12-04T00:00:00Z",
        source="demo_fallback",
    ),
}


def extract_hostname(raw_url: str) -> str:
    if not raw_url:
        return ""
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parsed = urlparse(candidate)
        return (parsed.hostname or "").lower().strip(".")
    except ValueError:
        return ""


def _registrable_domain(host: str) -> str:
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-1] in {"uk", "in", "ke", "au"} and parts[-2] in {"co", "org", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _is_homoglyph_or_punycode(host: str) -> bool:
    if not host:
        return False
    if "xn--" in host:
        return True
    return bool(MIXED_SCRIPT_RE.search(host))


def _check_typosquatting(host: str) -> Optional[tuple[str, str]]:
    if not host or host in {"localhost", "127.0.0.1"}:
        return None
    reg = _registrable_domain(host)
    main_label = reg.split(".")[0] if reg else ""
    if not main_label or len(main_label) < 5:
        return None

    # Check both full registrable label and hyphenated sub-tokens (e.g., paypa1-account-alert)
    tokens = [main_label] + [tok for tok in main_label.split("-") if len(tok) >= 5]
    for token in tokens:
        for brand, official_domains in TOP_BRANDS.items():
            if any(reg == d or reg.endswith(f".{d}") for d in official_domains):
                continue
            if token == brand:
                # Exact brand used inside a non-official domain (e.g., secure-airtel-verify.xyz)
                if len(tokens) > 1:
                    return token, brand
                continue
            dist = _levenshtein(token, brand)
            if 1 <= dist <= 2 and abs(len(token) - len(brand)) <= 2:
                return token, brand
    return None


def _is_local_host(host: str) -> bool:
    return host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}


def _add_signal(
    signals: list[SignalItem],
    seen_keys: set[tuple[str, str]],
    code: str,
    label: str,
    detail: str,
    weight: int,
    severity: str,
) -> None:
    key = (code, detail)
    if key in seen_keys:
        return
    seen_keys.add(key)
    signals.append(
        SignalItem(
            code=code,
            label=label,
            detail=detail,
            weight=weight,
            severity=severity,  # type: ignore[arg-type]
        )
    )


def evaluate_deterministic_signals(
    url: str,
    segments: list[SegmentInput],
    links: list[LinkInput],
    forms: list[FormInput],
    rdap: Optional[RdapInfo] = None,
) -> tuple[list[SignalItem], int, int]:
    """Evaluate hard and soft deterministic security signals."""
    signals: list[SignalItem] = []
    seen_keys: set[tuple[str, str]] = set()

    full_text = "\n".join(seg.text for seg in segments)
    hosts_to_check: list[str] = []

    page_host = extract_hostname(url)
    if page_host:
        hosts_to_check.append(page_host)

    for link in links:
        href_host = extract_hostname(link.href)
        if href_host:
            hosts_to_check.append(href_host)

    for match in URL_IN_TEXT_RE.findall(full_text):
        text_host = extract_hostname(match)
        if text_host:
            hosts_to_check.append(text_host)

    # 1. Hard signal: link text vs actual href mismatch
    for link in links:
        href_host = extract_hostname(link.href)
        if not href_host or _is_local_host(href_host):
            continue
        href_reg = _registrable_domain(href_host)
        link_text_lower = link.text.lower()

        # Case A: Link text itself contains a domain name (e.g., paypal.com)
        for text_domain in DOMAIN_IN_TEXT_RE.findall(link_text_lower):
            text_reg = _registrable_domain(text_domain)
            if "." in text_reg and text_reg != href_reg and not href_host.endswith(f".{text_reg}"):
                _add_signal(
                    signals,
                    seen_keys,
                    "LINK_MISMATCH",
                    "Spoofed link destination",
                    f"Link text displays '{text_domain}' but actually points to '{href_host}'.",
                    75,
                    "hard",
                )

        # Case B: Link text names a known brand while href goes to a non-official domain
        for brand, official_domains in LINK_BRAND_DOMAINS.items():
            if re.search(rf"\b{re.escape(brand)}\b", link_text_lower):
                if not any(href_reg == d or href_host.endswith(f".{d}") for d in official_domains):
                    _add_signal(
                        signals,
                        seen_keys,
                        "LINK_MISMATCH",
                        "Brand-to-domain link mismatch",
                        f"Link mentions '{brand}' but directs to unrelated domain '{href_host}'.",
                        75,
                        "hard",
                    )

    # 2. Hard signals: Punycode/homoglyph & typosquatting
    for host in hosts_to_check:
        if _is_homoglyph_or_punycode(host):
            _add_signal(
                signals,
                seen_keys,
                "HOMOGLYPH_DOMAIN",
                "Homoglyph / Punycode domain",
                f"Hostname '{host}' uses Punycode or mixed-script lookalike characters.",
                80,
                "hard",
            )
        typo = _check_typosquatting(host)
        if typo:
            token, brand = typo
            _add_signal(
                signals,
                seen_keys,
                "TYPOSQUATTING",
                "Lookalike brand domain",
                f"Domain '{host}' contains '{token}', closely mimicking '{brand}'.",
                70,
                "hard",
            )

    # 3. Hard signal: Insecure HTTP form requesting password/PIN
    for form in forms:
        if not form.has_password_or_pin:
            continue
        action_lower = (form.action or "").strip().lower()
        action_host = extract_hostname(action_lower)
        insecure_action = action_lower.startswith("http://") and not _is_local_host(action_host)
        insecure_page = url.strip().lower().startswith("http://") and not _is_local_host(page_host) and not action_lower.startswith("https://")
        if insecure_action or insecure_page:
            target_desc = action_lower or url
            _add_signal(
                signals,
                seen_keys,
                "INSECURE_CREDENTIAL_FORM",
                "Insecure HTTP credential form",
                f"Form collects password/PIN/OTP over unencrypted HTTP ({target_desc}).",
                70,
                "hard",
            )

    # 4. Hard signal: RDAP domain age
    if rdap and rdap.age_days is not None:
        if rdap.age_days < 14:
            _add_signal(
                signals,
                seen_keys,
                "NEW_DOMAIN_14D",
                "Newly registered domain (< 14 days)",
                f"Domain '{rdap.domain}' is only {rdap.age_days} days old (source: {rdap.source}).",
                60,
                "hard",
            )
        elif rdap.age_days < 30:
            _add_signal(
                signals,
                seen_keys,
                "NEW_DOMAIN_30D",
                "Recently registered domain (< 30 days)",
                f"Domain '{rdap.domain}' is {rdap.age_days} days old (source: {rdap.source}).",
                40,
                "hard",
            )

    # 5. Soft signals: suspicious TLDs, urgency, mobile-money keywords (capped at 30)
    for host in hosts_to_check:
        for tld in SUSPICIOUS_TLDS:
            if host.endswith(tld):
                _add_signal(
                    signals,
                    seen_keys,
                    "SUSPICIOUS_TLD",
                    "High-risk TLD",
                    f"Domain '{host}' uses a high-abuse TLD ({tld}).",
                    15,
                    "soft",
                )

    for pattern, desc in URGENCY_PATTERNS:
        if re.search(pattern, full_text, re.IGNORECASE):
            _add_signal(
                signals,
                seen_keys,
                "URGENCY_PATTERN",
                "Urgency / intimidation wording",
                desc,
                10,
                "soft",
            )

    for pattern, desc in MOBILE_MONEY_PATTERNS:
        if re.search(pattern, full_text, re.IGNORECASE):
            _add_signal(
                signals,
                seen_keys,
                "MOBILE_MONEY_PATTERN",
                "Mobile-money / payment lure",
                desc,
                10,
                "soft",
            )

    hard_raw = sum(s.weight for s in signals if s.severity == "hard")
    soft_raw = sum(s.weight for s in signals if s.severity == "soft")
    hard_score = min(95, hard_raw)
    soft_score = min(30, soft_raw)
    return signals, hard_score, soft_score


def score_to_verdict(score: int) -> str:
    if score >= 70:
        return "HIGH_RISK"
    if score >= 35:
        return "CAUTION"
    return "SAFE"


def compute_final_score(
    hard_score: int,
    soft_score: int,
    llm_score: Optional[int],
) -> tuple[int, str]:
    """Enforce hard-evidence floor online; combine hard + capped soft offline."""
    capped_hard = min(95, max(0, hard_score))
    if llm_score is not None:
        clamped_llm = min(100, max(0, llm_score))
        final_score = max(capped_hard, clamped_llm)
    else:
        final_score = min(95, capped_hard + min(35, max(0, soft_score)))
    return final_score, score_to_verdict(final_score)


def pick_primary_domain(url: str, links: list[LinkInput], segments: list[SegmentInput]) -> str:
    """Choose the most relevant external domain for RDAP age verification."""
    candidates: list[str] = []
    page_host = extract_hostname(url)
    if page_host and not _is_local_host(page_host):
        candidates.append(_registrable_domain(page_host))
    for link in links:
        host = extract_hostname(link.href)
        if host and not _is_local_host(host):
            candidates.append(_registrable_domain(host))
    for seg in segments:
        for match in URL_IN_TEXT_RE.findall(seg.text):
            host = extract_hostname(match)
            if host and not _is_local_host(host):
                candidates.append(_registrable_domain(host))

    for dom in candidates:
        if dom in DEMO_RDAP_FALLBACK:
            return dom
    return candidates[0] if candidates else ""


async def check_domain_rdap(domain: str) -> Optional[RdapInfo]:
    """Query RDAP for domain registration age with 2.5s timeout and 1h TTL cache."""
    if not domain or _is_local_host(domain):
        return None
    reg_domain = _registrable_domain(domain)

    now = time.time()
    cached = _RDAP_CACHE.get(reg_domain)
    if cached and (now - cached[0]) < _RDAP_TTL_SECONDS:
        return cached[1]

    result: Optional[RdapInfo] = None
    try:
        async with httpx.AsyncClient(timeout=2.5, follow_redirects=True) as client:
            resp = await client.get(f"https://rdap.org/domain/{reg_domain}")
            if resp.status_code == 200:
                payload = resp.json()
                for event in payload.get("events", []):
                    if event.get("eventAction") == "registration" and event.get("eventDate"):
                        reg_date_str = str(event["eventDate"])
                        reg_dt = datetime.fromisoformat(reg_date_str.replace("Z", "+00:00"))
                        age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)
                        result = RdapInfo(
                            domain=reg_domain,
                            age_days=age_days,
                            registered_at=reg_date_str,
                            source="rdap",
                        )
                        break
    except Exception:
        result = None

    if result is None and reg_domain in DEMO_RDAP_FALLBACK:
        result = DEMO_RDAP_FALLBACK[reg_domain]

    _RDAP_CACHE[reg_domain] = (now, result)
    return result
