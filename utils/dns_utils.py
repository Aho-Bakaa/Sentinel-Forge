"""
DNS record checkers used by Agent 0 (Domain Intelligence).
All functions are synchronous and should be called via asyncio.to_thread() from
async code.
"""

from typing import Optional

import dns.exception
import dns.resolver


def check_spf(domain: str) -> tuple[bool, Optional[str]]:
    """
    SPF lives as a TXT record on the root domain starting with 'v=spf1'.
    """
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=3)
        for rdata in answers:
            for txt_bytes in rdata.strings:
                decoded = txt_bytes.decode("utf-8", errors="ignore")
                if decoded.startswith("v=spf1"):
                    return True, decoded[:120]
        return False, None
    except Exception:
        return False, None


def check_dmarc(domain: str) -> tuple[bool, Optional[str]]:
    """
    DMARC lives as a TXT record on _dmarc.<domain>.
    """
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=3)
        for rdata in answers:
            for txt_bytes in rdata.strings:
                decoded = txt_bytes.decode("utf-8", errors="ignore")
                if "v=DMARC1" in decoded:
                    return True, decoded[:120]
        return False, None
    except Exception:
        return False, None


def check_dkim_proxy(domain: str) -> tuple[bool, Optional[str]]:
    """
    Proxy DKIM check via _domainkey.<domain> TXT record.

    Real DKIM validation requires selector-aware lookup such as
    google._domainkey.<domain>. A miss here does not prove DKIM is absent; it
    only means this coarse proxy check could not confirm it.
    """
    try:
        dns.resolver.resolve(f"_domainkey.{domain}", "TXT", lifetime=3)
        return True, None
    except Exception:
        return False, "DKIM selector unknown; selector-aware validation required (proxy check only)"


def check_dnssec(domain: str) -> tuple[bool, Optional[str]]:
    """
    Checks for DNSSEC by looking for DS or DNSKEY records.
    """
    for record_type in ("DS", "DNSKEY"):
        try:
            dns.resolver.resolve(domain, record_type, lifetime=3)
            return True, record_type
        except dns.exception.DNSException:
            continue
        except Exception:
            continue
    return False, None


def check_mx(domain: str) -> tuple[bool, Optional[str]]:
    """
    MX records indicate mail-server configuration.
    """
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=3)
        records = sorted(str(record.exchange).rstrip(".") for record in answers)
        return True, ", ".join(records[:3])
    except Exception:
        return False, None
