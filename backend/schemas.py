from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


class SegmentInput(BaseModel):
    id: int = Field(ge=0)
    text: str


class LinkInput(BaseModel):
    text: str = ""
    href: str = ""


class FormInput(BaseModel):
    action: str = ""
    has_password_or_pin: bool = False


class AnalyzeRequest(BaseModel):
    url: str = ""
    page_title: str = ""
    segments: list[SegmentInput] = Field(default_factory=list)
    raw_text: Optional[str] = None
    links: list[LinkInput] = Field(default_factory=list)
    forms: list[FormInput] = Field(default_factory=list)
    redacted_counts: dict[str, int] = Field(default_factory=dict)


class FlaggedSegment(BaseModel):
    segment_id: int
    tactic: str
    explanation: str


class ImpersonatedBrand(BaseModel):
    name: str
    official_verification_tip: str


class LLMAnalysis(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["SAFE", "CAUTION", "HIGH_RISK"]
    summary_standard: str
    summary_simple: str
    flagged_segments: list[FlaggedSegment] = Field(default_factory=list)
    actionable_steps: list[str] = Field(default_factory=list)
    if_already_clicked: list[str] = Field(default_factory=list)
    impersonated_brand: Optional[ImpersonatedBrand] = None


class ImageRedFlag(BaseModel):
    quote: str
    tactic: str
    explanation: str


class ImageLLMAnalysis(BaseModel):
    extracted_text: str
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["SAFE", "CAUTION", "HIGH_RISK"]
    summary_standard: str
    summary_simple: str
    red_flags: list[ImageRedFlag] = Field(default_factory=list)
    actionable_steps: list[str] = Field(default_factory=list)
    if_already_clicked: list[str] = Field(default_factory=list)
    impersonated_brand: Optional[ImpersonatedBrand] = None


class SignalItem(BaseModel):
    code: str
    label: str
    detail: str
    weight: int
    severity: Literal["hard", "soft"]


class RdapInfo(BaseModel):
    domain: str
    age_days: Optional[int] = None
    registered_at: Optional[str] = None
    source: str = "rdap"


class AnalyzeResponse(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["SAFE", "CAUTION", "HIGH_RISK"]
    hard_score: int
    soft_score: int
    llm_score: Optional[int] = None
    engine: str
    summary_standard: str
    summary_simple: str
    flagged_segments: list[FlaggedSegment] = Field(default_factory=list)
    segments: list[SegmentInput] = Field(default_factory=list)
    signals: list[SignalItem] = Field(default_factory=list)
    rdap: Optional[RdapInfo] = None
    redacted_counts: dict[str, int] = Field(default_factory=dict)
    actionable_steps: list[str] = Field(default_factory=list)
    if_already_clicked: list[str] = Field(default_factory=list)
    impersonated_brand: Optional[ImpersonatedBrand] = None


class AnalyzeImageResponse(BaseModel):
    extracted_text: str
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["SAFE", "CAUTION", "HIGH_RISK"]
    hard_score: int
    soft_score: int
    llm_score: Optional[int] = None
    engine: str
    summary_standard: str
    summary_simple: str
    red_flags: list[ImageRedFlag] = Field(default_factory=list)
    signals: list[SignalItem] = Field(default_factory=list)
    actionable_steps: list[str] = Field(default_factory=list)
    if_already_clicked: list[str] = Field(default_factory=list)
    impersonated_brand: Optional[ImpersonatedBrand] = None
