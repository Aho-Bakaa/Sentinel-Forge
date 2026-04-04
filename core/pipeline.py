import asyncio
import logging
import time
from urllib.parse import urlparse

from agents.agent05_http_probe import run_http_probe
from agents.agent0_domain import run_domain_intel
from agents.agent1_recon import run_recon_agent
from agents.agent2_fuzzer import run_fuzzer_agent
from agents.agent3_validator import run_visual_validator
from agents.agent4_performance import run_performance_agent
from agents.agent5_summarizer import run_summarizer_agent
from agents.agent_visual_analysis import run_visual_analysis_agent
from core.browser import BrowserSession
from core.config import settings
from core.visual_analysis import build_structural_visual_fallback, finalize_visual_output
from payloads import get_payload
from schemas.agent05_schemas import HttpProbeInput
from schemas.agent0_schemas import DomainIntelInput
from schemas.agent1_schemas import ReconInput
from schemas.agent2_schemas import FuzzerInput, FuzzerOutputAuthorized
from schemas.agent3_schemas import ValidatorInput, ValidatorOutput
from schemas.agent4_schemas import PerformanceInput
from schemas.agent5_schemas import SummarizerInput, SummarizerOutput, VisualProof
from schemas.shared import ScanMode
from schemas.visual_analysis_schemas import VisualAnalysisInput, VisualAnalysisOutput
from utils.request_dedup import deduplicate_requests
from utils.tech_fingerprint import fingerprint_tech_stack

logger = logging.getLogger(__name__)


async def run_pipeline(target_url: str, mode: ScanMode = ScanMode.gap_analysis) -> SummarizerOutput:
    domain = _extract_domain(target_url)
    domain_intel = await run_domain_intel(DomainIntelInput(domain=domain))
    probe_task = asyncio.create_task(run_http_probe(HttpProbeInput(base_url=target_url)))
    validator_pairs: list[tuple[ValidatorInput, ValidatorOutput]] = []

    async with BrowserSession(target_url) as session:
        await session.safe_goto(target_url)

        cleaned_html = await session.get_cleaned_html()
        screenshot_b64 = await session.take_screenshot_b64(full_page=True)
        page_title = await _safe_title(session)
        final_url = session.page.url if session.page else target_url
        visual_output = await _run_inline_visual_analysis(
            target_url=target_url,
            final_url=final_url,
            page_title=page_title,
            cleaned_html=cleaned_html,
            screenshot_b64=screenshot_b64,
        )

        deduped_requests = deduplicate_requests(session.network_requests, max_count=settings.request_dedup_max_count)
        recon_output = await run_recon_agent(
            ReconInput(
                domain_intel=domain_intel,
                network_requests=deduped_requests,
            )
        )

        tech_stack = fingerprint_tech_stack(session.network_requests)
        detected_forms = [form.model_dump(mode="json") for form in visual_output.forms if form.confidence >= 0.7]

        fuzzer_output = await run_fuzzer_agent(
            FuzzerInput(
                mode=mode,
                cleaned_html=cleaned_html,
                html_truncated=session.html_was_truncated,
                unprotected_endpoints=recon_output.unprotected_endpoints,
                tech_context=tech_stack,
                detected_forms=detected_forms,
            )
        )

        if mode == ScanMode.authorized_pentest and isinstance(fuzzer_output, FuzzerOutputAuthorized):
            for cmd in fuzzer_output.playwright_commands:
                before_b64 = await session.take_screenshot_b64()
                ttfb_before = session.last_ttfb_ms()
                payload_value = get_payload(cmd.payload_category, cmd.payload_index)
                request_snapshot = len(session.network_requests)

                command_ok = await session.execute_playwright_command(
                    cmd,
                    fill_value=payload_value if cmd.action.lower() == "fill" else None,
                )
                if not command_ok:
                    continue

                await session.page.wait_for_timeout(settings.browser_post_action_wait_ms)
                after_b64 = await session.take_screenshot_b64()
                ttfb_after = session.ttfb_since(request_snapshot)

                validator_input = ValidatorInput(
                    before_screenshot_b64=before_b64,
                    after_screenshot_b64=after_b64,
                    payload_category=cmd.payload_category,
                    payload_value=payload_value,
                    ttfb_before_ms=ttfb_before,
                    ttfb_after_ms=ttfb_after,
                )
                validator_output = await run_visual_validator(validator_input)
                validator_pairs.append((validator_input, validator_output))

        performance_output = await run_performance_agent(
            PerformanceInput(
                network_requests=session.network_requests,
                unprotected_endpoints=recon_output.unprotected_endpoints,
            )
        )

    http_probe_output = await probe_task
    validator_outputs = [pair[1] for pair in validator_pairs]
    summary = await run_summarizer_agent(
        SummarizerInput(
            mode=mode,
            domain_intel=domain_intel,
            recon_output=recon_output,
            fuzzer_output=fuzzer_output,
            validator_outputs=validator_outputs,
            performance_output=performance_output,
            http_probe_output=http_probe_output,
            html_was_truncated=session.html_was_truncated,
            visual_analysis_output=visual_output,
        )
    )
    summary.visual_proofs = [
        VisualProof(
            before_screenshot_b64=validator_input.before_screenshot_b64,
            after_screenshot_b64=validator_input.after_screenshot_b64,
            description=validator_output.visual_description,
            exploit_confirmed=validator_output.exploit_confirmed,
        )
        for validator_input, validator_output in validator_pairs
        if validator_output.exploit_confirmed
    ]
    return summary


async def _run_inline_visual_analysis(
    target_url: str,
    final_url: str,
    page_title: str | None,
    cleaned_html: str,
    screenshot_b64: str,
) -> VisualAnalysisOutput:
    started_at = time.perf_counter()
    try:
        result = await asyncio.wait_for(
            run_visual_analysis_agent(
                VisualAnalysisInput(
                    target_url=target_url,
                    final_url=final_url,
                    page_title=page_title,
                    cleaned_html=cleaned_html,
                    screenshot_b64=screenshot_b64,
                )
            ),
            timeout=settings.inline_visual_timeout_seconds,
        )
        if result.error:
            result = build_structural_visual_fallback(
                target_url=target_url,
                final_url=final_url,
                page_title=page_title,
                cleaned_html=cleaned_html,
                reason=result.error,
                error=result.error,
            )
        return finalize_visual_output(
            result,
            processing_time_ms=int((time.perf_counter() - started_at) * 1000),
        )
    except asyncio.TimeoutError:
        logger.warning(
            "Inline visual analysis timed out after %.1fs for %s",
            settings.inline_visual_timeout_seconds,
            target_url,
        )
        result = build_structural_visual_fallback(
            target_url=target_url,
            final_url=final_url,
            page_title=page_title,
            cleaned_html=cleaned_html,
            reason=f"Visual analysis exceeded {settings.inline_visual_timeout_seconds}s timeout.",
            error=f"Visual analysis exceeded {settings.inline_visual_timeout_seconds}s timeout.",
        )
        return finalize_visual_output(
            result,
            processing_time_ms=int((time.perf_counter() - started_at) * 1000),
        )
    except Exception as exc:
        logger.exception("Inline visual analysis failed for %s: %s", target_url, exc)
        result = build_structural_visual_fallback(
            target_url=target_url,
            final_url=final_url,
            page_title=page_title,
            cleaned_html=cleaned_html,
            reason=f"Visual analysis error: {exc}",
            error=f"Visual analysis error: {exc}",
        )
        return finalize_visual_output(
            result,
            processing_time_ms=int((time.perf_counter() - started_at) * 1000),
        )


async def _safe_title(session: BrowserSession) -> str | None:
    try:
        return await session.page.title()
    except Exception:
        return None


def _extract_domain(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.netloc or url
    return host.split(":")[0]
