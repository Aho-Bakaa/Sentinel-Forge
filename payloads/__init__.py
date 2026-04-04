from payloads.xss import XSS_PAYLOADS
from payloads.sqli import SQLI_PAYLOADS
from payloads.cmdi import CMDI_PAYLOADS

_REGISTRY: dict[str, list[str]] = {
    "xss":  XSS_PAYLOADS,
    "sqli": SQLI_PAYLOADS,
    "cmdi": CMDI_PAYLOADS,
}


def get_payload(category: str, index: int) -> str:
    """
    Looks up a payload by category name and index.
    The LLM in Agent 2 (authorized mode) returns only the index — the actual
    string never travels through the LLM, preventing prompt injection loops.

    Returns an empty string if the category or index is out of range.
    """
    payloads = _REGISTRY.get(category.lower(), [])
    if 0 <= index < len(payloads):
        return payloads[index]
    return ""


def get_all_payloads() -> dict[str, list[str]]:
    """Returns the full registry — injected into the LLM prompt in authorized mode."""
    return _REGISTRY
