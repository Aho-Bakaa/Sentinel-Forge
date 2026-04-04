import asyncio
import uuid

from fastapi import APIRouter, BackgroundTasks, HTTPException

from api.models import (
    ScanRecord,
    ScanRequest,
    ScanResponse,
    VisualAnalysisRequest,
    VisualAnalysisResponse,
)
from core.config import settings
from core.pipeline import run_pipeline
from core.visual_analysis import run_visual_analysis

router = APIRouter()

# In-memory scan store.
# Keyed by scan_id. Sufficient for a single-process dev build.
# Replace with Redis if you need persistence or multi-worker support.
_scans: dict[str, ScanRecord] = {}
_MAX_SCAN_STORE = 100


@router.post("/scan", response_model=ScanResponse, status_code=202)
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks) -> ScanResponse:
    """
    Accepts a scan request and immediately returns a scan_id.
    The pipeline runs as a background task. Poll GET /scan/{scan_id} for results.
    """
    _evict_if_full()
    scan_id = str(uuid.uuid4())
    record = ScanRecord(scan_id=scan_id, status="pending")
    _scans[scan_id] = record

    background_tasks.add_task(
        _execute_scan,
        scan_id=scan_id,
        target_url=str(request.target_url),
        mode=request.mode,
    )

    return ScanResponse(scan_id=scan_id, status="pending")


@router.get("/scan/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str) -> ScanResponse:
    """
    Returns the current status and result of a scan.
    Status values: pending | running | complete | failed
    """
    record = _scans.get(scan_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

    return ScanResponse(
        scan_id=record.scan_id,
        status=record.status,
        result=record.result,
        error=record.error,
    )


@router.get("/scans", response_model=list[ScanResponse])
async def list_scans() -> list[ScanResponse]:
    """Returns all scans in the current session (most recent first)."""
    return [
        ScanResponse(scan_id=r.scan_id, status=r.status, error=r.error)
        for r in reversed(list(_scans.values()))
    ]


@router.post("/analyze-visual", response_model=VisualAnalysisResponse)
async def analyze_visual(request: VisualAnalysisRequest) -> VisualAnalysisResponse:
    """
    Runs the baseline visual-analysis flow expected by the project contract.
    This is the minimum integration surface for form, CAPTCHA, and security
    element detection with confidence scores.
    """
    target_url = str(request.target_url)

    try:
        result = await asyncio.wait_for(
            run_visual_analysis(target_url=target_url),
            timeout=settings.scan_timeout_seconds,
        )
        is_fallback = "partial structural" in result.summary.lower() or bool(result.error)
        status = "partial" if is_fallback else "complete"
        return VisualAnalysisResponse(
            target_url=request.target_url,
            final_url=result.final_url,
            page_title=result.page_title,
            status=status,
            screenshot_mode=result.screenshot_mode,
            forms_detected=result.forms_detected,
            forms=result.forms,
            captcha_present=result.captcha_present,
            captchas=result.captchas,
            security_elements=result.security_elements,
            summary=result.summary,
            processing_time_ms=result.processing_time_ms,
            error=result.error,
        )
    except asyncio.TimeoutError:
        return VisualAnalysisResponse(
            target_url=request.target_url,
            final_url=target_url,
            status="failed",
            summary="Visual analysis timed out before completion.",
            error=f"Visual analysis exceeded {settings.scan_timeout_seconds} seconds.",
        )
    except Exception as e:
        return VisualAnalysisResponse(
            target_url=request.target_url,
            final_url=target_url,
            status="failed",
            summary="Visual analysis failed before a result could be produced.",
            error=str(e),
        )


async def _execute_scan(scan_id: str, target_url: str, mode) -> None:
    """
    Runs the full pipeline and updates the scan record on completion or failure.
    Never raises. All exceptions are caught and stored as scan errors.
    """
    _scans[scan_id].status = "running"

    try:
        result = await asyncio.wait_for(
            run_pipeline(target_url=target_url, mode=mode),
            timeout=settings.scan_timeout_seconds,
        )
        _scans[scan_id].status = "complete"
        _scans[scan_id].result = result

    except asyncio.TimeoutError:
        _scans[scan_id].status = "failed"
        _scans[scan_id].error = f"Scan exceeded {settings.scan_timeout_seconds} seconds."

    except PermissionError as e:
        _scans[scan_id].status = "failed"
        _scans[scan_id].error = f"Scope gate: {e}"

    except Exception as e:
        _scans[scan_id].status = "failed"
        _scans[scan_id].error = str(e)


def _evict_if_full() -> None:
    """Remove oldest completed/failed scans when the store exceeds capacity."""
    if len(_scans) < _MAX_SCAN_STORE:
        return
    removable = [sid for sid, rec in _scans.items() if rec.status in ("complete", "failed")]
    remove_count = max(1, len(removable) // 2)
    for sid in removable[:remove_count]:
        del _scans[sid]
