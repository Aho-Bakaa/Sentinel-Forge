"""
Agent 4 - Performance Posture Analyst (Stability and Bot-Exposure Assessor)

This stage is deterministic-first. It operates entirely on network timing data
already captured by the browser session and does not need to depend on an LLM
to produce useful structured output.
"""

from urllib.parse import urlparse

from core.config import settings
from schemas.agent4_schemas import AtRiskEndpoint, PerformanceInput, PerformanceOutput


async def run_performance_agent(inp: PerformanceInput) -> PerformanceOutput:
    """
    Computes stability and bot-exposure risk from captured network traffic.

    Returns structured output even when no text-model call is available. This
    keeps the performance stage useful during rate limits or transport failures.
    """
    if not inp.network_requests:
        return _sentinel("No network requests were captured during the browser session.")

    endpoint_stats = _build_endpoint_stats(inp)
    if not endpoint_stats:
        return _sentinel("No non-static endpoints were available for performance analysis.")

    missing_rate_limit_headers = _find_missing_rate_limit_headers(endpoint_stats, inp)
    cache_gaps = _find_cache_gaps(endpoint_stats)
    at_risk_endpoints = _find_at_risk_endpoints(endpoint_stats, inp, missing_rate_limit_headers)
    stability_risk_score = _calculate_stability_risk(at_risk_endpoints, missing_rate_limit_headers, cache_gaps)
    stability_justification = _build_justification(
        stability_risk_score=stability_risk_score,
        at_risk_endpoints=at_risk_endpoints,
        missing_rate_limit_headers=missing_rate_limit_headers,
        cache_gaps=cache_gaps,
    )

    return PerformanceOutput(
        status="complete",
        at_risk_endpoints=at_risk_endpoints,
        missing_rate_limit_headers=missing_rate_limit_headers,
        cache_gaps=cache_gaps,
        stability_risk_score=stability_risk_score,
        stability_justification=stability_justification,
    )


def _build_endpoint_stats(inp: PerformanceInput) -> dict[tuple[str, str], dict]:
    grouped: dict[tuple[str, str], dict] = {}

    for request in inp.network_requests:
        url = str(request.url)
        method = str(request.method or "GET").upper()
        path = urlparse(url).path.lower()

        if _is_static_asset(path):
            continue

        key = (url, method)
        headers = {str(k).lower(): str(v) for k, v in request.response_headers.items()}
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = {
                "url": url,
                "method": method,
                "path": path,
                "count": 1,
                "avg_response_ms": float(request.timing_ms),
                "avg_ttfb_ms": float(request.ttfb_ms),
                "headers": headers,
            }
            continue

        count = existing["count"] + 1
        existing["avg_response_ms"] = (
            (existing["avg_response_ms"] * existing["count"]) + float(request.timing_ms)
        ) / count
        existing["avg_ttfb_ms"] = (
            (existing["avg_ttfb_ms"] * existing["count"]) + float(request.ttfb_ms)
        ) / count
        existing["count"] = count

        if len(headers) > len(existing["headers"]):
            existing["headers"] = headers

    return grouped


def _find_missing_rate_limit_headers(
    endpoint_stats: dict[tuple[str, str], dict],
    inp: PerformanceInput,
) -> list[str]:
    unprotected_keys = {(ep.url, ep.method.upper()) for ep in inp.unprotected_endpoints}
    missing: list[str] = []

    for key, stats in endpoint_stats.items():
        if key not in unprotected_keys and not _looks_data_heavy(stats):
            continue
        if not _has_any_rate_limit_headers(stats["headers"]):
            missing.append(stats["url"])

    return sorted(set(missing))


def _find_cache_gaps(endpoint_stats: dict[tuple[str, str], dict]) -> list[str]:
    gaps: list[str] = []

    for stats in endpoint_stats.values():
        if stats["method"] != "GET":
            continue
        if not _looks_data_heavy(stats):
            continue

        cache_control = stats["headers"].get(settings.performance_cache_control_header, "").lower()
        if not cache_control or "no-store" in cache_control:
            gaps.append(stats["url"])

    return sorted(set(gaps))


def _find_at_risk_endpoints(
    endpoint_stats: dict[tuple[str, str], dict],
    inp: PerformanceInput,
    missing_rate_limit_headers: list[str],
) -> list[AtRiskEndpoint]:
    by_key = {(stats["url"], stats["method"]): stats for stats in endpoint_stats.values()}
    missing_set = set(missing_rate_limit_headers)
    at_risk: list[AtRiskEndpoint] = []

    for endpoint in inp.unprotected_endpoints:
        key = (endpoint.url, endpoint.method.upper())
        stats = by_key.get(key)
        if not stats:
            continue

        avg_ttfb_ms = float(stats["avg_ttfb_ms"])
        if avg_ttfb_ms <= settings.performance_at_risk_ttfb_ms_threshold:
            continue

        rps_tolerance = max(1, int(1000 / max(avg_ttfb_ms, 1.0)))
        has_missing_rl = stats["url"] in missing_set
        reason_bits = [
            f"Average TTFB is {round(avg_ttfb_ms, 1)} ms",
            endpoint.reason.rstrip("."),
        ]
        if has_missing_rl:
            reason_bits.append("explicit rate-limit headers were not observed")

        at_risk.append(
            AtRiskEndpoint(
                url=stats["url"],
                method=stats["method"],
                avg_response_ms=round(stats["avg_response_ms"], 1),
                estimated_rps_tolerance=rps_tolerance,
                reason="; ".join(reason_bits),
            )
        )

    at_risk.sort(key=lambda item: item.avg_response_ms, reverse=True)
    return at_risk


def _calculate_stability_risk(
    at_risk_endpoints: list[AtRiskEndpoint],
    missing_rate_limit_headers: list[str],
    cache_gaps: list[str],
) -> str:
    critical_candidates = [
        item for item in at_risk_endpoints if item.avg_response_ms > settings.performance_critical_response_ms_threshold
    ]
    high_candidates = [
        item for item in at_risk_endpoints if item.avg_response_ms > settings.performance_high_response_ms_threshold
    ]

    if len(critical_candidates) >= 2 and missing_rate_limit_headers:
        return "critical"
    if high_candidates or (cache_gaps and missing_rate_limit_headers):
        return "high"
    if missing_rate_limit_headers or cache_gaps or at_risk_endpoints:
        return "medium"
    return "low"


def _build_justification(
    stability_risk_score: str,
    at_risk_endpoints: list[AtRiskEndpoint],
    missing_rate_limit_headers: list[str],
    cache_gaps: list[str],
) -> str:
    if stability_risk_score == "low":
        return "Observed response times were acceptable and no material bot-load or caching gaps stood out in the sampled session."

    parts: list[str] = []
    if at_risk_endpoints:
        top = at_risk_endpoints[0]
        parts.append(
            f"The sampled session shows at-risk traffic on {top.url} with average response time around {top.avg_response_ms} ms and estimated tolerance near {top.estimated_rps_tolerance} requests per second per worker."
        )
    if missing_rate_limit_headers:
        parts.append(
            f"Explicit rate-limit headers were not observed on {len(missing_rate_limit_headers)} endpoint(s)."
        )
    if cache_gaps:
        parts.append(f"Potential cache gaps were observed on {len(cache_gaps)} data-heavy GET endpoint(s).")

    return " ".join(parts[:2]).strip()


def _has_any_rate_limit_headers(headers: dict[str, str]) -> bool:
    return any(name in headers for name in settings.performance_rate_limit_headers)


def _looks_data_heavy(stats: dict) -> bool:
    path = stats["path"]
    if any(hint in path for hint in settings.performance_data_heavy_hints):
        return True
    return stats["avg_response_ms"] >= settings.performance_data_heavy_response_ms_threshold


def _is_static_asset(path: str) -> bool:
    return path.endswith(settings.performance_static_suffixes)


def _sentinel(reason: str) -> PerformanceOutput:
    """Safe empty output when traffic could not be analysed meaningfully."""
    return PerformanceOutput(
        status="unavailable",
        at_risk_endpoints=[],
        missing_rate_limit_headers=[],
        cache_gaps=[],
        stability_risk_score="low",
        stability_justification=f"Performance analysis unavailable: {reason}",
    )
