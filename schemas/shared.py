from enum import Enum

from pydantic import BaseModel


class ScanMode(str, Enum):
    gap_analysis = "gap_analysis"
    authorized_pentest = "authorized_pentest"


class NetworkRequest(BaseModel):
    url: str
    method: str
    request_headers: dict[str, str]
    response_headers: dict[str, str]
    status_code: int
    timing_ms: float       # total round-trip in milliseconds
    ttfb_ms: float         # time to first byte
