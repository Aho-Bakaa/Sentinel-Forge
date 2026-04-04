from pydantic import BaseModel
from .shared import NetworkRequest
from .agent1_schemas import UnprotectedEndpoint


class PerformanceInput(BaseModel):
    network_requests: list[NetworkRequest]
    unprotected_endpoints: list[UnprotectedEndpoint]


class AtRiskEndpoint(BaseModel):
    url: str
    method: str
    avg_response_ms: float
    estimated_rps_tolerance: int    # rough requests-per-second before degradation
    reason: str


class PerformanceOutput(BaseModel):
    status: str                                 # "complete" | "partial" | "unavailable"
    at_risk_endpoints: list[AtRiskEndpoint]
    missing_rate_limit_headers: list[str]   # endpoint URLs lacking X-RateLimit-* or Retry-After
    cache_gaps: list[str]                   # expensive endpoints with no Cache-Control
    stability_risk_score: str               # "low" | "medium" | "high" | "critical"
    stability_justification: str
