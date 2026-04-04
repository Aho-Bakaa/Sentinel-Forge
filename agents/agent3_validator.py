"""
Agent 3 — Visual Validator (Screenshot Comparator)
Model: Google Gemini 2.5 Flash (vision)

Receives before/after viewport screenshots taken around each payload injection.
Confirms whether the payload caused a meaningful, exploit-confirming state change.
Also captures a lightweight performance signal from TTFB delta.
"""

from schemas.agent3_schemas import ValidatorInput, ValidatorOutput, PerformanceSignal
from utils.llm_client import gemini_vision_call, LLMParseError

_SYSTEM_PROMPT = """
You are a security analyst reviewing before-and-after screenshots of a web application
taken immediately before and after a security payload was injected into an input field.

Your tasks:
1. Compare the two screenshots carefully. Look for any of the following as evidence of a successful exploit:
   - Alert, confirm, or prompt dialog boxes (XSS)
   - Database error messages or stack traces visible in the page (SQLi)
   - Raw command output rendered in the page body (CMDi)
   - Unexpected page structure changes, content injection, or script execution artifacts
   - CAPTCHA or security challenge modals that appeared (indicates WAF triggered — exploit likely blocked)

2. Determine exploit_confirmed:
   - true: the after screenshot shows clear evidence that the payload executed or caused a meaningful security state change
   - false: the page looks the same, shows a generic error, or a security layer blocked the attempt

3. Assess the performance signal:
   - Compare the provided TTFB values before and after injection
   - A delta greater than 500ms is meaningful and may indicate a time-based blind injection succeeded
   - Report degraded: true only if ttfb_delta_ms > 500

Respond with valid JSON only. No prose, no markdown, no code fences.
Use this exact schema:
{
  "exploit_confirmed": false,
  "visual_description": "string (one sentence: what changed between before and after, or why nothing changed)",
  "performance_signal": {
    "degraded": false,
    "ttfb_delta_ms": 0.0,
    "note": "string"
  }
}
""".strip()


async def run_visual_validator(inp: ValidatorInput) -> ValidatorOutput:
    """
    Calls Gemini 2.5 Flash with before/after screenshots.
    Falls back to a safe non-confirmed sentinel on any failure.
    """
    user_text = (
        f"Payload category: {inp.payload_category}\n"
        f"Payload value: {inp.payload_value}\n"
        f"TTFB before injection: {inp.ttfb_before_ms:.1f}ms\n"
        f"TTFB after injection:  {inp.ttfb_after_ms:.1f}ms\n\n"
        "The FIRST image is the BEFORE screenshot (before payload injection).\n"
        "The SECOND image is the AFTER screenshot (after payload was submitted).\n\n"
        "Analyse the screenshots and respond with JSON only."
    )

    try:
        raw = await gemini_vision_call(
            system_prompt=_SYSTEM_PROMPT,
            before_b64=inp.before_screenshot_b64,
            after_b64=inp.after_screenshot_b64,
            user_text=user_text,
        )
        return _parse_output(raw, inp)

    except LLMParseError as e:
        return _sentinel(f"Gemini parse failure: {e}", inp)
    except Exception as e:
        return _sentinel(f"Agent 3 unexpected error: {e}", inp)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_output(raw: dict, inp: ValidatorInput) -> ValidatorOutput:
    ttfb_delta = abs(inp.ttfb_after_ms - inp.ttfb_before_ms)

    perf_raw = raw.get("performance_signal", {})
    perf = PerformanceSignal(
        degraded=bool(perf_raw.get("degraded", False)),
        ttfb_delta_ms=float(perf_raw.get("ttfb_delta_ms", ttfb_delta)),
        note=str(perf_raw.get("note", "")),
    )

    return ValidatorOutput(
        exploit_confirmed=bool(raw.get("exploit_confirmed", False)),
        visual_description=str(raw.get("visual_description", "No description provided.")),
        performance_signal=perf,
    )


def _sentinel(reason: str, inp: ValidatorInput) -> ValidatorOutput:
    """Safe non-confirmed output — pipeline continues, exploit is not flagged."""
    ttfb_delta = abs(inp.ttfb_after_ms - inp.ttfb_before_ms)
    return ValidatorOutput(
        exploit_confirmed=False,
        visual_description=f"Validation skipped: {reason}",
        performance_signal=PerformanceSignal(
            degraded=ttfb_delta > 500,
            ttfb_delta_ms=ttfb_delta,
            note="Computed from timing data — visual comparison unavailable.",
        ),
    )
