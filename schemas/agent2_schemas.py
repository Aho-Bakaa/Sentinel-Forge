from typing import Optional

from pydantic import BaseModel, Field

from .agent1_schemas import UnprotectedEndpoint
from .shared import ScanMode


class FuzzerInput(BaseModel):
    mode: ScanMode
    cleaned_html: str
    html_truncated: bool = False
    unprotected_endpoints: list[UnprotectedEndpoint] = Field(default_factory=list)
    payload_categories: list[str] = Field(default_factory=lambda: ["xss", "sqli", "cmdi"])
    tech_context: list[str] = Field(default_factory=list)
    detected_forms: list[dict] = Field(default_factory=list)


class VulnerabilityProbability(BaseModel):
    field_selector: str
    endpoint: str
    risk_category: str
    confidence: str
    reason: str
    evidence_type: str = "structural"
    corroborated: bool = False


class PlaywrightCommand(BaseModel):
    action: str
    selector: Optional[str] = None
    value: Optional[str] = None
    payload_category: str
    payload_index: int


class FuzzerOutputGapMode(BaseModel):
    mode: str = "gap_analysis"
    vulnerability_map: list[VulnerabilityProbability] = Field(default_factory=list)


class FuzzerOutputAuthorized(BaseModel):
    mode: str = "authorized_pentest"
    playwright_commands: list[PlaywrightCommand] = Field(default_factory=list)
