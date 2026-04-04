from typing import Optional

from pydantic import BaseModel, Field


class DomainIntelInput(BaseModel):
    domain: str


class DnsGap(BaseModel):
    record_type: str
    present: bool
    assessment: str = "unknown"
    detail: Optional[str] = None


class DomainIntelOutput(BaseModel):
    domain: str
    registrable_domain: Optional[str] = None
    email_security_domain: Optional[str] = None
    is_subdomain: bool = False
    domain_age_days: Optional[int] = None
    registration_date: Optional[str] = None
    dns_gaps: list[DnsGap] = Field(default_factory=list)
    subdomains_discovered: list[str] = Field(default_factory=list)
    ssl_status: str
    ssl_expiry_date: Optional[str] = None
    hosting_provider: Optional[str] = None
    reputation_flags: list[str] = Field(default_factory=list)
    takeover_risks: list[str] = Field(default_factory=list)
