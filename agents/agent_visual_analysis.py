"""
Baseline visual analysis agent.

This agent exists to satisfy the minimum AI-service contract expected by the
project requirements: full-page visual analysis of forms, CAPTCHAs, and
security-related UI elements with confidence scores.
"""

import logging

from schemas.visual_analysis_schemas import (
    DetectedCaptcha,
    DetectedField,
    DetectedForm,
    SecurityElement,
    VisualAnalysisInput,
    VisualAnalysisOutput,
)
from utils.llm_client import LLMParseError, gemini_image_json_call

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """
You are an AI vision analyst for website security UX inspection.

You will receive:
1. A full-page screenshot of a web page.
2. Cleaned structural HTML containing only forms and interactive elements.
3. Basic page metadata such as URL and title.

Your job is to identify and classify:
- Forms and their likely purpose (login, signup, search, contact, payment, reset_password, unknown)
- Important input fields within those forms
- CAPTCHA implementations or visible anti-bot challenges
- Security-related UI elements such as authentication interfaces, password reset flows,
  payment surfaces, MFA prompts, social login buttons, or security challenge banners

Rules:
- Return valid JSON only.
- Do not speculate wildly. If an element is uncertain, lower confidence.
- Confidence must be a numeric score between 0.0 and 1.0.
- Keep descriptions concise and implementation-focused.
- Only classify something as a security element when it directly represents authentication,
  anti-bot verification, password reset, payment, MFA, or social login.
- Do not classify generic marketing CTAs, product prompts, or cookie-consent/privacy banners
  as security elements unless they are directly part of a security challenge.
- If an element is generic or ambiguous, omit it instead of forcing a security label.

Use this exact schema:
{
  "forms_detected": 0,
  "forms": [
    {
      "form_type": "login|signup|search|contact|payment|reset_password|unknown",
      "selector_hint": "string or null",
      "submit_text": "string or null",
      "confidence": 0.0,
      "fields": [
        {
          "label": "string",
          "input_type": "string",
          "name": "string or null",
          "required": false,
          "validation_signals": ["string"],
          "confidence": 0.0
        }
      ]
    }
  ],
  "captcha_present": false,
  "captchas": [
    {
      "type": "visible_checkbox|invisible|challenge|unknown",
      "provider": "recaptcha|hcaptcha|turnstile|custom|unknown",
      "selector_hint": "string or null",
      "confidence": 0.0
    }
  ],
  "security_elements": [
    {
      "type": "authentication_interface|payment_interface|mfa_prompt|password_reset|social_login|security_challenge|unknown",
      "description": "string",
      "selector_hint": "string or null",
      "confidence": 0.0
    }
  ],
  "summary": "string"
}
""".strip()


async def run_visual_analysis_agent(inp: VisualAnalysisInput) -> VisualAnalysisOutput:
    user_text = (
        f"Target URL: {inp.target_url}\n"
        f"Final URL: {inp.final_url}\n"
        f"Page title: {inp.page_title or 'Unknown'}\n\n"
        "Cleaned interactive HTML:\n"
        f"{inp.cleaned_html}\n\n"
        "Analyze the screenshot and HTML together. Respond with JSON only."
    )

    try:
        raw = await gemini_image_json_call(
            system_prompt=_SYSTEM_PROMPT,
            image_b64=inp.screenshot_b64,
            user_text=user_text,
        )
        return _parse_output(raw, inp)
    except LLMParseError as e:
        logger.warning("Visual analysis LLM parse error for %s: %s", inp.target_url, e)
        return _sentinel(inp, f"Visual analysis unavailable: {e}")
    except Exception as e:
        logger.exception("Visual analysis agent error for %s: %s", inp.target_url, e)
        return _sentinel(inp, f"Visual analysis unavailable: {e}")


def _parse_output(raw: dict, inp: VisualAnalysisInput) -> VisualAnalysisOutput:
    forms = []
    for item in raw.get("forms", []):
        if not isinstance(item, dict):
            continue
        fields = []
        for field in item.get("fields", []):
            if not isinstance(field, dict):
                continue
            fields.append(
                DetectedField(
                    label=str(field.get("label", "")),
                    input_type=str(field.get("input_type", "unknown")),
                    name=_as_optional_string(field.get("name")),
                    required=bool(field.get("required", False)),
                    validation_signals=_as_string_list(field.get("validation_signals", [])),
                    confidence=_clamp_confidence(field.get("confidence", 0.0)),
                )
            )
        forms.append(
            DetectedForm(
                form_type=str(item.get("form_type", "unknown")),
                selector_hint=_as_optional_string(item.get("selector_hint")),
                submit_text=_as_optional_string(item.get("submit_text")),
                fields=fields,
                confidence=_clamp_confidence(item.get("confidence", 0.0)),
            )
        )

    captchas = [
        DetectedCaptcha(
            type=str(item.get("type", "unknown")),
            provider=_as_optional_string(item.get("provider")),
            selector_hint=_as_optional_string(item.get("selector_hint")),
            confidence=_clamp_confidence(item.get("confidence", 0.0)),
        )
        for item in raw.get("captchas", [])
        if isinstance(item, dict)
    ]

    security_elements = [
        SecurityElement(
            type=str(item.get("type", "unknown")),
            description=str(item.get("description", "")),
            selector_hint=_as_optional_string(item.get("selector_hint")),
            confidence=_clamp_confidence(item.get("confidence", 0.0)),
        )
        for item in raw.get("security_elements", [])
        if isinstance(item, dict)
    ]
    security_elements = _normalize_security_elements(security_elements)

    forms_detected = raw.get("forms_detected", len(forms))
    try:
        forms_detected = max(int(forms_detected), len(forms))
    except (TypeError, ValueError):
        forms_detected = len(forms)

    captcha_present = bool(raw.get("captcha_present", bool(captchas)))

    return VisualAnalysisOutput(
        target_url=inp.target_url,
        final_url=inp.final_url,
        page_title=inp.page_title,
        status="complete",
        forms_detected=forms_detected,
        forms=forms,
        captcha_present=captcha_present,
        captchas=captchas,
        security_elements=security_elements,
        summary=str(raw.get("summary", "")).strip(),
    )


def _sentinel(inp: VisualAnalysisInput, reason: str) -> VisualAnalysisOutput:
    return VisualAnalysisOutput(
        target_url=inp.target_url,
        final_url=inp.final_url,
        page_title=inp.page_title,
        status="failed",
        forms_detected=0,
        forms=[],
        captcha_present=False,
        captchas=[],
        security_elements=[],
        summary=reason,
        error=reason,
    )


def _clamp_confidence(value) -> float:
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return 0.0


def _as_optional_string(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _as_string_list(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None]


def _normalize_security_elements(elements: list[SecurityElement]) -> list[SecurityElement]:
    normalized: list[SecurityElement] = []

    for element in elements:
        text = " ".join(
            part.lower()
            for part in (element.type, element.description, element.selector_hint or "")
            if part
        )

        if _looks_like_cookie_or_privacy_ui(text):
            continue

        if element.type == "authentication_interface" and _looks_like_generic_cta(text):
            continue

        normalized.append(element)

    return normalized


def _looks_like_cookie_or_privacy_ui(text: str) -> bool:
    return any(token in text for token in ("cookie", "consent", "privacy", "tracking"))


def _looks_like_generic_cta(text: str) -> bool:
    auth_markers = ("login", "log in", "signup", "sign up", "sign in", "register", "account", "password", "oauth", "sso")
    generic_markers = ("get started", "learn more", "index your code", "book demo", "contact sales", "try now", "explore")
    return any(marker in text for marker in generic_markers) and not any(marker in text for marker in auth_markers)
