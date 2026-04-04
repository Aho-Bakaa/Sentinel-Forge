from pydantic import BaseModel, Field

from .agent0_schemas import DomainIntelOutput
from .shared import NetworkRequest


class ReconInput(BaseModel):
    domain_intel: DomainIntelOutput
    network_requests: list[NetworkRequest]


class HeaderGap(BaseModel):
    header_name: str
    severity: str
    recommendation: str
    url: str | None = None


class CookieGap(BaseModel):
    cookie_name: str
    missing_flags: list[str]
    severity: str
    url: str


class UnprotectedEndpoint(BaseModel):
    url: str
    method: str
    reason: str
    confidence: str


class ReconOutput(BaseModel):
    confirmed_security_layers: list[str] = Field(default_factory=list)
    header_gaps: list[HeaderGap] = Field(default_factory=list)
    cookie_gaps: list[CookieGap] = Field(default_factory=list)
    unprotected_endpoints: list[UnprotectedEndpoint] = Field(default_factory=list)
    protection_status: str = "unclear"
    protection_notes: list[str] = Field(default_factory=list)
    domain_context_conflicts: list[str] = Field(default_factory=list)
