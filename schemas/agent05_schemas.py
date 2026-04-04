from typing import Optional

from pydantic import BaseModel, Field


class HttpProbeInput(BaseModel):
    base_url: str


class ProbeHit(BaseModel):
    path: str
    status_code: int
    content_preview: str
    severity: str
    finding: str
    final_url: Optional[str] = None
    content_type: Optional[str] = None
    method: str = "GET"
    matched_signature: Optional[str] = None


class HttpProbeOutput(BaseModel):
    hits: list[ProbeHit] = Field(default_factory=list)
    probed_count: int = 0
    error: Optional[str] = None
