import asyncio
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Optional

import dns.resolver
import requests
import whois as python_whois

from core.config import settings
from schemas.agent0_schemas import DnsGap, DomainIntelInput, DomainIntelOutput
from utils.dns_utils import check_dkim_proxy, check_dmarc, check_dnssec, check_mx, check_spf


async def run_domain_intel(inp: DomainIntelInput) -> DomainIntelOutput:
    domain = inp.domain
    registrable_domain = _registrable_domain(domain)
    email_security_domain = registrable_domain
    is_subdomain = registrable_domain != domain

    (domain_age_days, registration_date), dns_gaps, subdomains, (ssl_status, ssl_expiry), hosting_provider = (
        await asyncio.gather(
            asyncio.to_thread(_get_whois, registrable_domain),
            asyncio.to_thread(_get_dns_gaps, email_security_domain),
            asyncio.to_thread(_get_subdomains, registrable_domain),
            asyncio.to_thread(_get_ssl_status, domain),
            asyncio.to_thread(_infer_hosting_provider, domain),
        )
    )
    takeover_risks = await asyncio.to_thread(_check_subdomain_takeovers, subdomains)

    return DomainIntelOutput(
        domain=domain,
        registrable_domain=registrable_domain,
        email_security_domain=email_security_domain,
        is_subdomain=is_subdomain,
        domain_age_days=domain_age_days,
        registration_date=registration_date,
        dns_gaps=dns_gaps,
        subdomains_discovered=subdomains,
        ssl_status=ssl_status,
        ssl_expiry_date=ssl_expiry,
        hosting_provider=hosting_provider,
        reputation_flags=[],
        takeover_risks=takeover_risks,
    )


def _get_whois(domain: str) -> tuple[Optional[int], Optional[str]]:
    try:
        record = python_whois.whois(domain)
        creation = record.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if not isinstance(creation, datetime):
            return None, None
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - creation).days
        return age_days, creation.isoformat()
    except Exception:
        return None, None


def _get_dns_gaps(domain: str) -> list[DnsGap]:
    checks = [
        ("SPF", check_spf(domain)),
        ("DMARC", check_dmarc(domain)),
        ("DKIM", check_dkim_proxy(domain)),
        ("DNSSEC", check_dnssec(domain)),
        ("MX", check_mx(domain)),
    ]
    gaps: list[DnsGap] = []
    for record_type, (present, detail) in checks:
        assessment = "present" if present else "missing"
        if record_type == "DKIM" and not present and detail and "proxy check only" in detail.lower():
            assessment = "not_confirmed"
        gaps.append(
            DnsGap(
                record_type=record_type,
                present=present,
                assessment=assessment,
                detail=detail,
            )
        )
    return gaps


def _get_subdomains(domain: str) -> list[str]:
    url = f"https://crt.sh/?q={domain}&output=json"
    for attempt in range(3):
        try:
            response = requests.get(url, timeout=15)
            if response.status_code != 200:
                raise RuntimeError(f"crt.sh returned {response.status_code}")
            data = response.json()
            subdomains: set[str] = set()
            for entry in data:
                for name in str(entry.get("name_value", "")).split("\n"):
                    value = name.strip().lstrip("*.")
                    if value and value.endswith(f".{domain}") and value != domain:
                        subdomains.add(value)
            return sorted(subdomains)
        except Exception:
            if attempt < 2:
                time.sleep(2**attempt)
    return []


def _get_ssl_status(domain: str) -> tuple[str, Optional[str]]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as wrapped:
                cert = wrapped.getpeercert()
                not_after = cert.get("notAfter")
                if not not_after:
                    return "valid", None
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                status = "expired" if expiry < datetime.now(timezone.utc) else "valid"
                return status, expiry.isoformat()
    except ssl.SSLCertVerificationError:
        return "self_signed", None
    except Exception:
        return "none", None


def _infer_hosting_provider(domain: str) -> str:
    try:
        try:
            cname_answers = dns.resolver.resolve(domain, "CNAME", lifetime=8)
            cname = str(cname_answers[0].target).lower()
            for suffix, provider in settings.hosting_cname_signals:
                if suffix in cname:
                    return provider
        except Exception:
            pass

        try:
            a_answers = dns.resolver.resolve(domain, "A", lifetime=8)
            ip = str(a_answers[0])
            if any(ip.startswith(prefix) for prefix in settings.hosting_cloudflare_ip_prefixes):
                return "Cloudflare"
        except Exception:
            pass
    except Exception:
        pass

    return "Unknown"


def _check_subdomain_takeovers(subdomains: list[str]) -> list[str]:
    findings: list[str] = []
    for subdomain in subdomains[:10]:
        try:
            answers = dns.resolver.resolve(subdomain, "CNAME", lifetime=3)
        except Exception:
            continue

        if not answers:
            continue

        cname = str(getattr(answers[0], "target", answers[0])).rstrip(".").lower()
        provider = None
        matched_suffix = None
        for suffix, name in settings.domain_takeover_suffixes:
            if cname.endswith(suffix):
                provider = name
                matched_suffix = suffix
                break
        if not provider or not matched_suffix:
            continue

        try:
            with socket.create_connection((subdomain, 80), timeout=3):
                continue
        except Exception:
            findings.append(f"{subdomain} -> {matched_suffix} (possible {provider} takeover)")

    return findings


def _registrable_domain(domain: str) -> str:
    labels = [label for label in domain.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)

    suffix_pair = ".".join(labels[-2:])
    if suffix_pair in settings.registrable_multi_part_suffixes and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])
