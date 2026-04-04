from urllib.parse import urlparse

from schemas.shared import NetworkRequest


def deduplicate_requests(requests: list[NetworkRequest], max_count: int = 40) -> list[NetworkRequest]:
    must_keep: list[NetworkRequest] = []
    grouped: dict[tuple[str, str], list[NetworkRequest]] = {}

    for request in requests:
        method = request.method.upper()
        if request.status_code >= 400 or method in {"POST", "PUT", "DELETE", "PATCH"}:
            must_keep.append(request)
            continue

        parsed = urlparse(request.url)
        segments = [segment for segment in parsed.path.split("/") if segment]
        prefix = "/".join(segments[:2])
        key = (parsed.hostname or "", prefix)
        grouped.setdefault(key, []).append(request)

    chosen = list(must_keep)
    for group in grouped.values():
        representative = max(
            group,
            key=lambda item: (len(item.response_headers), item.timing_ms),
        )
        chosen.append(representative)

    deduped: dict[tuple[str, str, int], NetworkRequest] = {}
    for request in chosen:
        key = (request.url, request.method.upper(), request.status_code)
        existing = deduped.get(key)
        if existing is None or len(request.response_headers) > len(existing.response_headers):
            deduped[key] = request

    ordered = sorted(deduped.values(), key=lambda item: item.timing_ms, reverse=True)
    return ordered[:max_count]
