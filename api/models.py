from typing import Optional

from pydantic import BaseModel, Field, HttpUrl

from schemas.shared import ScanMode
from schemas.agent5_schemas import SummarizerOutput
from schemas.visual_analysis_schemas import DetectedCaptcha, DetectedForm, SecurityElement


class ScanRequest(BaseModel):
    target_url: HttpUrl
    mode: ScanMode = ScanMode.gap_analysis


class ScanRecord(BaseModel):
    scan_id: str
    status: str                             # "pending" | "running" | "complete" | "failed"
    result: Optional[SummarizerOutput] = None
    error: Optional[str] = None


class ScanResponse(BaseModel):
    scan_id: str
    status: str
    result: Optional[SummarizerOutput] = None
    error: Optional[str] = None


class VisualAnalysisRequest(BaseModel):
    target_url: HttpUrl


class VisualAnalysisResponse(BaseModel):
    target_url: HttpUrl
    final_url: str
    page_title: Optional[str] = None
    status: str
    screenshot_mode: str = "full_page"
    forms_detected: int = 0
    forms: list[DetectedForm] = Field(default_factory=list)
    captcha_present: bool = False
    captchas: list[DetectedCaptcha] = Field(default_factory=list)
    security_elements: list[SecurityElement] = Field(default_factory=list)
    summary: str = ""
    processing_time_ms: Optional[int] = None
    error: Optional[str] = None
