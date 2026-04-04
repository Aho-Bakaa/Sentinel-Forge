import asyncio
import time

from agents.agent_visual_analysis import run_visual_analysis_agent
from core.browser import BrowserSession
from core.config import settings
from schemas.visual_analysis_schemas import (
    DetectedCaptcha,
    DetectedField,
    DetectedForm,
    SecurityElement,
    VisualAnalysisInput,
    VisualAnalysisOutput,
)


async def run_visual_analysis(target_url: str) -> VisualAnalysisOutput:
    started_at = time.perf_counter()

    cleaned_html, screenshot_b64, page_title, final_url = await _capture_visual_context(target_url)

    elapsed_before_model = time.perf_counter() - started_at
    remaining_seconds = max(5.0, float(settings.scan_timeout_seconds) - elapsed_before_model - 1.0)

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
            timeout=remaining_seconds,
        )
    except asyncio.TimeoutError:
        result = build_structural_visual_fallback(
            target_url=target_url,
            final_url=final_url,
            page_title=page_title,
            cleaned_html=cleaned_html,
        )
    else:
        if result.error:
            result = build_structural_visual_fallback(
                target_url=target_url,
                final_url=final_url,
                page_title=page_title,
                cleaned_html=cleaned_html,
                reason=result.error,
            )

    result.processing_time_ms = int((time.perf_counter() - started_at) * 1000)
    return result


async def _capture_visual_context(target_url: str) -> tuple[str, str, str | None, str]:
    async with BrowserSession(target_url) as session:
        await session.safe_goto(target_url)

        cleaned_html = await session.get_cleaned_html()
        screenshot_b64 = await session.take_screenshot_b64(full_page=True)
        page_title = await _safe_title(session)
        final_url = session.page.url if session.page else target_url

    return cleaned_html, screenshot_b64, page_title, final_url


async def _safe_title(session: BrowserSession) -> str | None:
    try:
        return await session.page.title()
    except Exception:
        return None


def build_structural_visual_fallback(
    target_url: str,
    final_url: str,
    page_title: str | None,
    cleaned_html: str,
    reason: str = "Returned a partial structural analysis because the full visual model exceeded the time budget.",
) -> VisualAnalysisOutput:
    text = cleaned_html.lower()
    forms: list[DetectedForm] = []
    captchas: list[DetectedCaptcha] = []
    security_elements: list[SecurityElement] = []

    field_tokens = []
    if any(token in text for token in settings.visual_fallback_search_tokens):
        field_tokens.append(
            DetectedField(label="Search", input_type="text", confidence=settings.visual_fallback_field_confidence)
        )
        forms.append(
            DetectedForm(
                form_type="search",
                fields=field_tokens,
                confidence=settings.visual_fallback_search_confidence,
            )
        )
    elif any(token in text for token in settings.visual_fallback_auth_tokens):
        if "password" in text:
            field_tokens.append(
                DetectedField(label="Password", input_type="password", confidence=settings.visual_fallback_field_confidence)
            )
        if "email" in text:
            field_tokens.append(
                DetectedField(label="Email", input_type="email", confidence=settings.visual_fallback_field_confidence)
            )
        form_type = "signup" if any(token in text for token in settings.visual_fallback_signup_tokens) else "login"
        forms.append(
            DetectedForm(
                form_type=form_type,
                fields=field_tokens,
                confidence=settings.visual_fallback_auth_form_confidence,
            )
        )
        security_elements.append(
            SecurityElement(
                type="authentication_interface",
                description="Partial structural analysis identified an authentication-related form.",
                confidence=settings.visual_fallback_security_element_confidence,
            )
        )
    elif any(token in text for token in settings.visual_fallback_generic_form_tokens):
        forms.append(
            DetectedForm(
                form_type="unknown",
                fields=[],
                confidence=settings.visual_fallback_unknown_form_confidence,
            )
        )

    if any(token in text for token in settings.visual_fallback_captcha_tokens):
        captchas.append(
            DetectedCaptcha(
                type="unknown",
                provider="turnstile" if "turnstile" in text else None,
                confidence=settings.visual_fallback_captcha_confidence,
            )
        )
        security_elements.append(
            SecurityElement(
                type="security_challenge",
                description="Partial structural analysis detected a CAPTCHA or anti-bot marker.",
                confidence=settings.visual_fallback_security_element_confidence,
            )
        )

    return VisualAnalysisOutput(
        target_url=target_url,
        final_url=final_url,
        page_title=page_title,
        forms_detected=len(forms),
        forms=forms,
        captcha_present=bool(captchas),
        captchas=captchas,
        security_elements=security_elements,
        summary=reason,
    )
