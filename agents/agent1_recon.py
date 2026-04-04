from core.config import settings
from schemas.agent1_schemas import CookieGap, HeaderGap, ReconInput, ReconOutput, UnprotectedEndpoint
from schemas.shared import NetworkRequest
from utils.header_analysis import parse_csp_strictness
from utils.llm_client import LLMParseError, groq_json_call

_SYSTEM_PROMPT = """
You are a network security analyst. You will receive:
1. domain_intel: structured JSON from a pre-flight domain intelligence sweep.
2. network_requests: an array of intercepted HTTP requests/responses from a live page load.

Return passive security posture findings only. Use valid JSON only.
""".strip()


async def run_recon_agent(inp: ReconInput) -> ReconOutput:
    user_content = inp.model_dump_json(exclude_none=True)
    try:
        raw = await groq_json_call(system_prompt=_SYSTEM_PROMPT, user_content=user_content)
        cookie_gaps = _analyze_cookies(inp.network_requests)
        return _parse_output(raw, inp.network_requests, cookie_gaps)
    except LLMParseError as exc:
        return _sentinel(f"LLM parse failure: {exc}")
    except Exception as exc:
        return _sentinel(f"Agent 1 unexpected error: {exc}")


def _parse_output(
    raw: dict,
    network_requests: list[NetworkRequest] | None = None,
    cookie_gaps: list[CookieGap] | None = None,
) -> ReconOutput:
    network_requests = network_requests or []
    cookie_gaps = list(cookie_gaps or [])

    header_gaps = [
        HeaderGap(
            header_name=str(item.get("header_name", "")),
            severity=str(item.get("severity", "low")),
            recommendation=str(item.get("recommendation", "")),
            url=item.get("url"),
        )
        for item in raw.get("header_gaps", [])
        if isinstance(item, dict)
    ]
    confirmed_layers = [str(item) for item in raw.get("confirmed_security_layers", []) if item is not None]
    protection_status = str(raw.get("protection_status", "unclear"))
    unprotected = [
        UnprotectedEndpoint(**item) for item in raw.get("unprotected_endpoints", []) if isinstance(item, dict)
    ]

    header_gaps = _post_process_csp_gaps(header_gaps, network_requests)
    unprotected = _filter_unprotected_endpoints(unprotected, confirmed_layers, protection_status)
    normalized_status = _normalize_protection_status(protection_status, confirmed_layers, unprotected)

    return ReconOutput(
        confirmed_security_layers=confirmed_layers,
        header_gaps=header_gaps,
        cookie_gaps=cookie_gaps,
        unprotected_endpoints=unprotected,
        protection_status=normalized_status,
        protection_notes=[str(item) for item in raw.get("protection_notes", []) if item is not None],
        domain_context_conflicts=[str(item) for item in raw.get("domain_context_conflicts", []) if item is not None],
    )


def _analyze_cookies(network_requests: list[NetworkRequest]) -> list[CookieGap]:
    gaps: list[CookieGap] = []
    for request in network_requests:
        raw_cookie = request.response_headers.get("set-cookie") or request.response_headers.get("Set-Cookie")
        if not raw_cookie:
            continue

        for cookie_line in _split_cookie_header(str(raw_cookie)):
            parts = [part.strip() for part in cookie_line.split(";") if part.strip()]
            if not parts or "=" not in parts[0]:
                continue

            cookie_name = parts[0].split("=", 1)[0].strip()
            attrs = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
            missing_flags = [
                flag
                for flag, attr in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                if attr not in attrs
            ]
            if not missing_flags:
                continue

            sensitive = any(token in cookie_name.lower() for token in settings.cookie_sensitive_name_tokens)
            severity = "high" if sensitive and any(flag in {"Secure", "HttpOnly"} for flag in missing_flags) else "medium"
            gaps.append(
                CookieGap(
                    cookie_name=cookie_name,
                    missing_flags=missing_flags,
                    severity=severity,
                    url=request.url,
                )
            )
    return gaps


def _split_cookie_header(value: str) -> list[str]:
    if "\n" in value:
        return [line.strip() for line in value.splitlines() if line.strip()]
    return [value.strip()]


def _post_process_csp_gaps(header_gaps: list[HeaderGap], network_requests: list[NetworkRequest]) -> list[HeaderGap]:
    csp_request = next(
        (
            request
            for request in network_requests
            if (request.response_headers.get("content-security-policy") or request.response_headers.get("Content-Security-Policy"))
        ),
        None,
    )

    if csp_request is None:
        return header_gaps

    csp_value = csp_request.response_headers.get("content-security-policy") or csp_request.response_headers.get("Content-Security-Policy") or ""
    header_gaps = [gap for gap in header_gaps if gap.header_name.lower() != "content-security-policy"]

    strictness = parse_csp_strictness(str(csp_value))
    if strictness["level"] == "weak":
        header_gaps.append(
            HeaderGap(
                header_name="Content-Security-Policy (weak)",
                severity="high",
                recommendation=", ".join(strictness["issues"]) or "CSP allows unsafe directives.",
                url=csp_request.url,
            )
        )

    return header_gaps


def _sentinel(reason: str) -> ReconOutput:
    return ReconOutput(
        confirmed_security_layers=[],
        header_gaps=[],
        cookie_gaps=[],
        unprotected_endpoints=[],
        protection_status="unclear",
        protection_notes=[],
        domain_context_conflicts=[reason],
    )


def _filter_unprotected_endpoints(
    endpoints: list[UnprotectedEndpoint],
    confirmed_layers: list[str],
    protection_status: str,
) -> list[UnprotectedEndpoint]:
    protection_signals = " ".join(layer.lower() for layer in confirmed_layers)
    has_perimeter = any(marker in protection_signals for marker in settings.perimeter_protection_markers)
    if not has_perimeter and protection_status not in {"protected", "partially_protected"}:
        return endpoints

    filtered: list[UnprotectedEndpoint] = []
    for endpoint in endpoints:
        if endpoint.confidence in {"medium", "high"}:
            filtered.append(
                UnprotectedEndpoint(
                    url=endpoint.url,
                    method=endpoint.method,
                    reason=f"{endpoint.reason}; perimeter protection is present, so exposure is not fully confirmed.",
                    confidence="low",
                )
            )
        else:
            filtered.append(endpoint)
    return filtered


def _normalize_protection_status(
    status: str,
    confirmed_layers: list[str],
    endpoints: list[UnprotectedEndpoint],
) -> str:
    normalized = status if status in {"protected", "partially_protected", "unclear", "unprotected"} else "unclear"
    protection_signals = " ".join(layer.lower() for layer in confirmed_layers)
    has_perimeter = any(marker in protection_signals for marker in settings.perimeter_protection_markers)
    if has_perimeter and normalized == "unprotected":
        return "partially_protected"
    if has_perimeter and not endpoints:
        return "protected"
    return normalized
