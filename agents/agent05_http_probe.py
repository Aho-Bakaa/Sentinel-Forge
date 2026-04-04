import asyncio
import json
import re
import uuid
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urljoin

from core.config import settings
from schemas.agent05_schemas import HttpProbeInput, HttpProbeOutput, ProbeHit

try:
    import httpx
except Exception:  # pragma: no cover
    httpx = None


async def run_http_probe(inp: HttpProbeInput) -> HttpProbeOutput:
    if httpx is None:
        return HttpProbeOutput(hits=[], probed_count=0, error="httpx not installed")

    base_url = inp.base_url.rstrip("/") + "/"
    timeout = httpx.Timeout(settings.http_probe_timeout_seconds)
    probe_paths = list(settings.http_probe_paths)

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            baselines = await _build_baselines(client, base_url)
            tasks = [_probe_one(client, base_url, path, baselines) for path in probe_paths]
            hits = [item for item in await asyncio.gather(*tasks) if item is not None]
            return HttpProbeOutput(hits=hits, probed_count=len(probe_paths))
    except Exception as exc:
        return HttpProbeOutput(hits=[], probed_count=len(probe_paths), error=str(exc))


async def _build_baselines(client, base_url: str) -> dict[str, Any]:
    missing_path = f"__lw_probe_missing__{uuid.uuid4().hex}"
    root_get, missing_get, missing_post = await asyncio.gather(
        _safe_request(client, "GET", base_url),
        _safe_request(client, "GET", urljoin(base_url, missing_path)),
        _safe_request(client, "POST", urljoin(base_url, missing_path)),
    )
    return {
        "root_get": root_get,
        "missing_get": missing_get,
        "missing_post": missing_post,
    }


async def _probe_one(client, base_url: str, path: str, baselines: dict[str, Any]) -> ProbeHit | None:
    method = "POST" if path == "/graphql" else "GET"
    kwargs = {}
    if path == "/graphql":
        kwargs["json"] = {"query": "{__typename}"}
    response = await _safe_request(client, method, urljoin(base_url, path.lstrip("/")), **kwargs)
    if response is None:
        return None
    return _hit_from_response(path, response, baselines=baselines, method=method)


async def _safe_request(client, method: str, url: str, **kwargs):
    try:
        return await client.request(method, url, **kwargs)
    except Exception:
        return None


def _hit_from_response(
    path: str,
    response,
    baselines: dict[str, Any] | None = None,
    method: str = "GET",
) -> ProbeHit | None:
    if response is None:
        return None

    baselines = baselines or {}
    status_code = int(getattr(response, "status_code", 0) or 0)
    if status_code not in {200, 403}:
        return None

    text = str(getattr(response, "text", "") or "")
    content_type = _content_type(response)
    final_url = str(getattr(response, "url", ""))

    if path == "/.env":
        signature = _match_env_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "critical", "Sensitive server-side file appears directly accessible over HTTP.", method, signature)
        return None

    if path == "/.git/config":
        signature = _match_git_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "critical", "Git repository metadata appears directly accessible over HTTP.", method, signature)
        return None

    if path in {"/swagger.json", "/openapi.json"}:
        signature = _match_openapi_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "high", "API schema appears directly accessible over HTTP.", method, signature)
        return None

    if path == "/api-docs":
        signature = _match_api_docs_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "high", "API documentation appears directly accessible over HTTP.", method, signature)
        return None

    if path == "/graphql":
        signature = _match_graphql_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "medium", "GraphQL endpoint responded to a probe request.", method, signature)
        return None

    if path == "/.well-known/security.txt":
        signature = _match_security_txt_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "info", "security.txt is published and discoverable.", method, signature)
        return None

    if path == "/robots.txt":
        signature = _match_robots_signature(response, baselines)
        if signature:
            return _build_hit(path, response, "info", "robots.txt is publicly accessible and enumerates crawler hints.", method, signature)
        return None

    if path in {"/admin", "/admin/login", "/wp-admin"}:
        signature = _match_admin_signature(path, response, baselines)
        if signature:
            return _build_hit(path, response, "high", "Administrative surface appears reachable from the public internet.", method, signature)
        return None

    return None


def _build_hit(path: str, response, severity: str, finding: str, method: str, matched_signature: str) -> ProbeHit:
    return ProbeHit(
        path=path,
        status_code=int(getattr(response, "status_code", 0) or 0),
        content_preview=str(getattr(response, "text", "") or "")[:200],
        severity=severity,
        finding=finding,
        final_url=str(getattr(response, "url", "")),
        content_type=_content_type(response),
        method=method,
        matched_signature=matched_signature,
    )


def _content_type(response) -> str:
    headers = getattr(response, "headers", {}) or {}
    try:
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                return str(value).lower()
    except Exception:
        pass
    if hasattr(headers, "get"):
        value = headers.get("content-type") or headers.get("Content-Type")
        if value:
            return str(value).lower()
    return ""


def _looks_like_html(response) -> bool:
    content_type = _content_type(response)
    text = str(getattr(response, "text", "") or "").lower()
    return "html" in content_type or "<html" in text or "<!doctype html" in text


def _normalize_body_for_similarity(text: str) -> str:
    normalized = text.lower()
    normalized = re.sub(r"\b[0-9a-f]{8,}\b", "", normalized)
    normalized = re.sub(r"\b\d{4,}\b", "", normalized)
    normalized = re.sub(r"\s+", " ", normalized)
    return normalized[:1000].strip()


def _similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def _is_soft_fallback(response, baseline_response) -> bool:
    if response is None or baseline_response is None:
        return False
    if not _looks_like_html(response) or not _looks_like_html(baseline_response):
        return False
    return _similarity(
        _normalize_body_for_similarity(str(getattr(response, "text", "") or "")),
        _normalize_body_for_similarity(str(getattr(baseline_response, "text", "") or "")),
    ) >= settings.http_probe_similarity_threshold


def _match_env_signature(response, baselines: dict[str, Any] | None) -> str | None:
    baselines = baselines or {}
    text = str(getattr(response, "text", "") or "")
    if getattr(response, "status_code", 0) != 200 or _looks_like_html(response):
        return None
    if _is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get")):
        return None

    lowered = text.lower()
    for marker in settings.http_probe_env_markers:
        if marker in lowered:
            return marker.rstrip("=")

    env_lines = [line for line in text.splitlines() if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", line.strip())]
    if len(env_lines) >= 2:
        return "multiple env assignments"
    return None


def _match_git_signature(response, baselines: dict[str, Any] | None) -> str | None:
    text = str(getattr(response, "text", "") or "")
    if getattr(response, "status_code", 0) != 200 or _looks_like_html(response):
        return None
    if baselines and (_is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get"))):
        return None
    for marker in settings.http_probe_git_markers:
        if marker.lower() in text.lower():
            return marker
    return None


def _match_openapi_signature(response, baselines: dict[str, Any] | None) -> str | None:
    if getattr(response, "status_code", 0) != 200 or _looks_like_html(response):
        return None
    if baselines and (_is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get"))):
        return None
    try:
        parsed = json.loads(str(getattr(response, "text", "") or ""))
    except json.JSONDecodeError:
        return None
    if ("swagger" in parsed or "openapi" in parsed) and ("paths" in parsed or "components" in parsed):
        return "openapi schema keys"
    return None


def _match_api_docs_signature(response, baselines: dict[str, Any] | None) -> str | None:
    json_signature = _match_openapi_signature(response, baselines)
    if json_signature:
        return json_signature
    if getattr(response, "status_code", 0) != 200 or not _looks_like_html(response):
        return None
    if baselines and (_is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get"))):
        return None
    text = str(getattr(response, "text", "") or "").lower()
    for marker in settings.http_probe_api_docs_html_markers:
        if marker in text:
            return marker
    return None


def _match_graphql_signature(response, baselines: dict[str, Any] | None) -> str | None:
    if getattr(response, "status_code", 0) != 200 or _looks_like_html(response):
        return None
    if "json" not in _content_type(response):
        return None
    if baselines and _is_soft_fallback(response, baselines.get("missing_post")):
        return None
    try:
        parsed = json.loads(str(getattr(response, "text", "") or ""))
    except json.JSONDecodeError:
        return None
    if "data" in parsed:
        return "graphql data field"
    errors = parsed.get("errors")
    if isinstance(errors, list) and errors:
        return "graphql errors field"
    return None


def _match_security_txt_signature(response, baselines: dict[str, Any] | None) -> str | None:
    if getattr(response, "status_code", 0) != 200 or _looks_like_html(response):
        return None
    if baselines and (_is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get"))):
        return None
    text = str(getattr(response, "text", "") or "").lower()
    for marker in settings.http_probe_security_txt_markers:
        if marker in text:
            return marker.replace(":", "")
    return None


def _match_robots_signature(response, baselines: dict[str, Any] | None) -> str | None:
    if getattr(response, "status_code", 0) != 200 or _looks_like_html(response):
        return None
    if baselines and (_is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get"))):
        return None
    text = str(getattr(response, "text", "") or "").lower()
    if "user-agent:" not in text:
        return None
    if "disallow:" in text:
        return "disallow"
    return None


def _match_admin_signature(path: str, response, baselines: dict[str, Any] | None) -> str | None:
    status_code = int(getattr(response, "status_code", 0) or 0)
    text = str(getattr(response, "text", "") or "").lower()
    final_url = str(getattr(response, "url", "") or "").lower()
    headers = getattr(response, "headers", {}) or {}

    if baselines and (
        _is_soft_fallback(response, baselines.get("root_get")) or _is_soft_fallback(response, baselines.get("missing_get"))
    ):
        return None

    if _looks_like_security_checkpoint(text, final_url):
        return None

    marker = next((token for token in settings.http_probe_admin_markers if token in text or token in final_url), None)
    if not marker:
        return None

    if not any(admin_path in final_url for admin_path in settings.http_probe_admin_paths):
        return None

    if status_code == 200:
        if marker in {"login", "password", "username"} and not any(
            admin_path in final_url for admin_path in settings.http_probe_admin_paths[:-1]
        ):
            return None
        return marker

    if status_code == 403:
        if any(str(key).lower() == "www-authenticate" for key in headers):
            return "www-authenticate"
        if marker in {"admin", "dashboard", "wordpress", "wp-admin"} and any(
            token in text for token in settings.http_probe_admin_body_markers
        ):
            return marker

    return None


def _looks_like_security_checkpoint(text: str, final_url: str) -> bool:
    combined = f"{text} {final_url}"
    return any(marker in combined for marker in settings.http_probe_security_checkpoint_markers)
