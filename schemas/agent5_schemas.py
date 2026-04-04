from typing import Optional, Union

from pydantic import BaseModel, Field

from .agent05_schemas import HttpProbeOutput
from .agent0_schemas import DomainIntelOutput
from .agent1_schemas import ReconOutput
from .agent2_schemas import FuzzerOutputAuthorized, FuzzerOutputGapMode
from .agent3_schemas import ValidatorOutput
from .agent4_schemas import PerformanceOutput
from .shared import ScanMode
from .visual_analysis_schemas import VisualAnalysisOutput


class VisualProof(BaseModel):
    before_screenshot_b64: str
    after_screenshot_b64: str
    description: str
    exploit_confirmed: bool


class CriticalFinding(BaseModel):
    title: str
    severity: str
    business_risk: str
    technical_detail: str
    owasp_category: Optional[str] = None
    evidence: list[str] = Field(default_factory=list)


class RemediationStep(BaseModel):
    finding_title: str
    priority: int
    action: str


class SummarizerInput(BaseModel):
    mode: ScanMode
    domain_intel: DomainIntelOutput
    recon_output: ReconOutput
    fuzzer_output: Union[FuzzerOutputGapMode, FuzzerOutputAuthorized]
    validator_outputs: list[ValidatorOutput]
    performance_output: PerformanceOutput
    http_probe_output: Optional[HttpProbeOutput] = None
    html_was_truncated: bool = False
    visual_analysis_output: Optional[VisualAnalysisOutput] = None


class SummarizerOutput(BaseModel):
    overall_score: int
    risk_level: str = "low"
    infrastructure_score: int = 100
    application_score: int = 100
    exposure_score: int = 100
    score_confidence: str = "medium"
    score_margin: int = 0
    mode: ScanMode
    critical_findings: list[CriticalFinding] = Field(default_factory=list)
    domain_level_gaps: list[str] = Field(default_factory=list)
    visual_proofs: list[VisualProof] = Field(default_factory=list)
    visual_analysis: Optional[VisualAnalysisOutput] = None
    visual_analysis_summary: str = ""
    forms_detected: int = 0
    forms: list = Field(default_factory=list)
    captcha_present: bool = False
    captchas: list = Field(default_factory=list)
    security_elements: list = Field(default_factory=list)
    performance_risks: str = ""
    remediation_steps: list[RemediationStep] = Field(default_factory=list)
