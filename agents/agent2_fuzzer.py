import json
import re

from core.config import settings
from payloads import get_all_payloads
from schemas.agent2_schemas import (
    FuzzerInput,
    FuzzerOutputAuthorized,
    FuzzerOutputGapMode,
    PlaywrightCommand,
    VulnerabilityProbability,
)
from schemas.shared import ScanMode
from utils.llm_client import LLMParseError, groq_json_call

_GAP_SYSTEM_PROMPT = """
You are a web application penetration tester performing gap analysis on a target application.
You will receive:
1. cleaned_html: stripped HTML containing only form elements, inputs, buttons, and interactive controls.
2. unprotected_endpoints: a list of endpoints identified as lacking explicit rate limiting in the sampled session.
3. tech_context: detected technology stack signals from response headers - use this to improve payload relevance.
4. detected_forms: confirmed form structures detected via visual analysis - treat these as ground-truth field evidence.

Return a ranked vulnerability probability map in valid JSON only.
""".strip()

_AUTHORIZED_SYSTEM_PROMPT = """
You are a web application penetration tester performing an authorized security test.
You will receive:
1. cleaned_html: stripped HTML of interactive elements.
2. unprotected_endpoints: endpoints with no rate limiting.
3. available_payloads: payload categories mapped to indexed payload arrays.
4. tech_context: detected technology stack signals from response headers - use this to improve payload relevance.
5. detected_forms: confirmed form structures detected via visual analysis - treat these as ground-truth field evidence.

Return valid JSON only.
""".strip()


async def run_fuzzer_agent(inp: FuzzerInput) -> FuzzerOutputGapMode | FuzzerOutputAuthorized:
    if inp.mode == ScanMode.authorized_pentest:
        _assert_authorized_scope()
        return await _run_authorized(inp)
    return await _run_gap_analysis(inp)


async def _run_gap_analysis(inp: FuzzerInput) -> FuzzerOutputGapMode:
    user_content = {
        "cleaned_html": inp.cleaned_html,
        "unprotected_endpoints": [endpoint.model_dump() for endpoint in inp.unprotected_endpoints],
    }
    if inp.tech_context:
        user_content["tech_context"] = inp.tech_context
    if inp.detected_forms:
        user_content["detected_forms"] = inp.detected_forms

    try:
        raw = await groq_json_call(system_prompt=_GAP_SYSTEM_PROMPT, user_content=json.dumps(user_content))
        return _parse_gap_output(raw)
    except LLMParseError:
        return _gap_sentinel("LLM parse failure")
    except Exception as exc:
        return _gap_sentinel(f"Agent 2 gap-analysis error: {exc}")


async def _run_authorized(inp: FuzzerInput) -> FuzzerOutputAuthorized:
    user_content = {
        "cleaned_html": inp.cleaned_html,
        "unprotected_endpoints": [endpoint.model_dump() for endpoint in inp.unprotected_endpoints],
        "available_payloads": get_all_payloads(),
    }
    if inp.tech_context:
        user_content["tech_context"] = inp.tech_context
    if inp.detected_forms:
        user_content["detected_forms"] = inp.detected_forms

    try:
        raw = await groq_json_call(system_prompt=_AUTHORIZED_SYSTEM_PROMPT, user_content=json.dumps(user_content))
        return _parse_authorized_output(raw, inp.cleaned_html)
    except LLMParseError:
        return FuzzerOutputAuthorized(playwright_commands=[])
    except Exception:
        return FuzzerOutputAuthorized(playwright_commands=[])


def _parse_gap_output(raw: dict) -> FuzzerOutputGapMode:
    items: list[VulnerabilityProbability] = []
    for value in raw.get("vulnerability_map", []):
        if not isinstance(value, dict):
            continue
        items.append(
            VulnerabilityProbability(
                field_selector=str(value.get("field_selector", "")),
                endpoint=str(value.get("endpoint", "")),
                risk_category=str(value.get("risk_category", "")),
                confidence=_normalize_confidence(value.get("confidence")),
                reason=str(value.get("reason", "")),
                evidence_type=_normalize_evidence_type(value.get("evidence_type"), value.get("reason", "")),
                corroborated=_normalize_corroboration(
                    value.get("corroborated"),
                    value.get("evidence_type"),
                    value.get("reason", ""),
                ),
            )
        )
    return FuzzerOutputGapMode(vulnerability_map=_reduce_gap_noise(items))


def _parse_authorized_output(raw: dict, cleaned_html: str) -> FuzzerOutputAuthorized:
    commands: list[PlaywrightCommand] = []
    for cmd in raw.get("playwright_commands", []):
        if not isinstance(cmd, dict):
            continue
        index = cmd.get("payload_index", -1)
        if not isinstance(index, int) or index < 0:
            continue

        command = PlaywrightCommand(
            action=str(cmd.get("action", "fill")),
            selector=cmd.get("selector"),
            value=cmd.get("value"),
            payload_category=str(cmd.get("payload_category", "")),
            payload_index=index,
        )
        if command.action.lower() in {"fill", "click"} and command.selector:
            if not _selector_token_supported(command.selector, cleaned_html):
                continue
        commands.append(command)

    return FuzzerOutputAuthorized(playwright_commands=commands)


def _selector_token_supported(selector: str, cleaned_html: str) -> bool:
    selector = selector or ""
    html = cleaned_html.lower()

    attr_match = re.search(r"\[(name|id|type)=['\"]?([a-zA-Z0-9_-]+)", selector)
    if attr_match:
        return attr_match.group(2).lower() in html

    id_match = re.search(r"#([a-zA-Z0-9_-]+)", selector)
    if id_match:
        return id_match.group(1).lower() in html

    class_match = re.search(r"\.([a-zA-Z0-9_-]+)", selector)
    if class_match:
        return class_match.group(1).lower() in html

    tag_match = re.search(r"^([a-zA-Z][a-zA-Z0-9_-]*)", selector)
    if tag_match:
        return tag_match.group(1).lower() in html

    return True


def _assert_authorized_scope() -> None:
    if not settings.authorized_testing_confirmed:
        raise PermissionError(
            "Authorized pentest mode requires AUTHORIZED_TESTING_CONFIRMED=true in your .env file. "
            "Only enable this when testing a self-owned asset or under an active engagement."
        )


def _gap_sentinel(reason: str) -> FuzzerOutputGapMode:
    return FuzzerOutputGapMode(vulnerability_map=[])


def _reduce_gap_noise(items: list[VulnerabilityProbability]) -> list[VulnerabilityProbability]:
    filtered: list[VulnerabilityProbability] = []
    for item in items:
        risk = item.risk_category.lower()
        selector_text = " ".join((item.field_selector, item.endpoint, item.reason)).lower()
        weak_structural = item.evidence_type == "structural" and not item.corroborated

        is_auth_surface = _has_any(
            selector_text,
            ("first", "last", "email", "password", "confirm", "signup", "sign-up", "login", "auth", "register", "account"),
        )
        is_search_surface = _has_any(selector_text, ("search", "query", "repositories"))
        is_newsletter_surface = _has_any(selector_text, ("newsletter", "subscribe", "waitlist", "your email", "email address"))
        is_referral_surface = _has_any(selector_text, ("referral", "promo", "coupon", "invite code", "discount code"))
        is_rich_text_surface = _has_any(
            selector_text,
            ("comment", "feedback", "message", "textarea", "editor", "review", "description", "body", "content"),
        )

        if risk == "credential_stuffing" and item.confidence != "high":
            continue
        if weak_structural and (is_auth_surface or is_search_surface or is_newsletter_surface or is_referral_surface):
            continue
        if risk == "sqli" and not item.corroborated and (is_search_surface or is_newsletter_surface or is_referral_surface):
            continue
        if risk == "xss" and not item.corroborated and is_search_surface and not is_rich_text_surface:
            continue
        if risk in {"xss", "sqli"} and item.confidence == "low" and not is_rich_text_surface and not item.corroborated:
            continue

        filtered.append(item)

    return _dedupe_gap_findings(filtered)


def _dedupe_gap_findings(items: list[VulnerabilityProbability]) -> list[VulnerabilityProbability]:
    deduped: dict[tuple[str, str, str], VulnerabilityProbability] = {}
    for item in items:
        key = (
            item.field_selector.strip().lower(),
            item.endpoint.strip().lower(),
            item.risk_category.strip().lower(),
        )
        existing = deduped.get(key)
        if existing is None or _confidence_rank(item.confidence) > _confidence_rank(existing.confidence):
            deduped[key] = item
    return list(deduped.values())


def _normalize_confidence(value) -> str:
    text = str(value or "low").lower()
    return text if text in {"low", "medium", "high"} else "low"


def _normalize_evidence_type(value, reason: str) -> str:
    text = str(value or "").strip().lower()
    if text in {"structural", "endpoint", "behavioral", "validated"}:
        return text

    reason_text = str(reason or "").lower()
    if _has_any(reason_text, ("validator", "confirmed", "visual proof", "exploit")):
        return "validated"
    if _has_any(reason_text, ("error message", "runtime", "behavior", "response pattern", "observed response")):
        return "behavioral"
    if _has_any(reason_text, ("unprotected endpoint", "rate limiting", "rate-limit", "endpoint exposure", "header gap")):
        return "endpoint"
    return "structural"


def _normalize_corroboration(value, evidence_type, reason: str) -> bool:
    if isinstance(value, bool):
        return value
    return str(evidence_type or "").lower() in {"behavioral", "validated"}


def _has_any(text: str, needles: tuple[str, ...]) -> bool:
    return any(needle in text for needle in needles)


def _confidence_rank(value: str) -> int:
    return {"low": 0, "medium": 1, "high": 2}.get(value, 0)
