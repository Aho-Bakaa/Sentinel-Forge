from typing import Optional

from pydantic import BaseModel, Field


class DetectedField(BaseModel):
    label: str = ""
    input_type: str = "unknown"
    name: Optional[str] = None
    required: bool = False
    validation_signals: list[str] = Field(default_factory=list)
    confidence: float = 0.0


class DetectedForm(BaseModel):
    form_type: str = "unknown"
    selector_hint: Optional[str] = None
    submit_text: Optional[str] = None
    fields: list[DetectedField] = Field(default_factory=list)
    confidence: float = 0.0


class DetectedCaptcha(BaseModel):
    type: str = "unknown"
    provider: Optional[str] = None
    selector_hint: Optional[str] = None
    confidence: float = 0.0


class SecurityElement(BaseModel):
    type: str
    description: str
    selector_hint: Optional[str] = None
    confidence: float = 0.0


class VisualAnalysisInput(BaseModel):
    target_url: str
    final_url: str
    page_title: Optional[str] = None
    cleaned_html: str = ""
    screenshot_b64: str


class VisualAnalysisOutput(BaseModel):
    target_url: str
    final_url: str
    page_title: Optional[str] = None
    status: str = "complete"
    screenshot_mode: str = "full_page"
    forms_detected: int = 0
    forms: list[DetectedForm] = Field(default_factory=list)
    captcha_present: bool = False
    captchas: list[DetectedCaptcha] = Field(default_factory=list)
    security_elements: list[SecurityElement] = Field(default_factory=list)
    summary: str = ""
    processing_time_ms: Optional[int] = None
    error: Optional[str] = None
