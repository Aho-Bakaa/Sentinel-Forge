from typing import Optional

from pydantic import BaseModel, HttpUrl

from schemas.shared import ScanMode
from schemas.agent5_schemas import SummarizerOutput
from schemas.visual_analysis_schemas import VisualAnalysisOutput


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


class VisualAnalysisResponse(VisualAnalysisOutput):
    target_url: HttpUrl
