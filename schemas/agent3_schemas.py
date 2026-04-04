from pydantic import BaseModel


class PerformanceSignal(BaseModel):
    degraded: bool
    ttfb_delta_ms: float
    note: str


class ValidatorInput(BaseModel):
    before_screenshot_b64: str      # base64-encoded PNG (viewport only)
    after_screenshot_b64: str
    payload_category: str
    payload_value: str
    ttfb_before_ms: float
    ttfb_after_ms: float


class ValidatorOutput(BaseModel):
    exploit_confirmed: bool
    visual_description: str         # one-sentence plain English
    performance_signal: PerformanceSignal
