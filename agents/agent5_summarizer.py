from dataclasses import dataclass, field

from core.config import settings
from schemas.agent2_schemas import FuzzerOutputGapMode
from schemas.agent5_schemas import CriticalFinding, RemediationStep, SummarizerInput, SummarizerOutput
from schemas.shared import ScanMode


@dataclass
class _FindingRecord:
    title: str
    severity: str
    business_risk: str
    technical_detail: str
    source: str
    evidence_level: str
    evidence: list[str] = field(default_factory=list)


async def run_summarizer_agent(inp: SummarizerInput) -> SummarizerOutput:
    records = _build_finding_records(inp)
    records = _dedupe_records(records)
    infrastructure_score, application_score, exposure_score = _score_all_dimensions(records)
    overall_score = _overall_score_from_dimensions(
        infrastructure_score=infrastructure_score,
        application_score=application_score,
        exposure_score=exposure_score,
    )
    risk_level = _risk_level_for_score(overall_score, records)
    score_confidence, score_margin = _compute_score_confidence(records, inp.html_was_truncated)

    visual = inp.visual_analysis_output if inp.mode == ScanMode.gap_analysis else None

    return SummarizerOutput(
        overall_score=overall_score,
        risk_level=risk_level,
        infrastructure_score=infrastructure_score,
        application_score=application_score,
        exposure_score=exposure_score,
        score_confidence=score_confidence,
        score_margin=score_margin,
        mode=inp.mode,
        critical_findings=[
            CriticalFinding(
                title=record.title,
                severity=record.severity,
                business_risk=record.business_risk,
                technical_detail=record.technical_detail,
                owasp_category=_owasp_for_record(record),
                evidence=record.evidence,
            )
            for record in records
        ],
        domain_level_gaps=_build_domain_gap_lines(inp),
        visual_proofs=[],
        visual_analysis=visual,
        visual_analysis_summary=visual.summary if visual else "",
        forms_detected=visual.forms_detected if visual else 0,
        forms=[form.model_dump(mode="json") for form in visual.forms] if visual else [],
        captcha_present=visual.captcha_present if visual else False,
        captchas=[c.model_dump(mode="json") for c in visual.captchas] if visual else [],
        security_elements=[e.model_dump(mode="json") for e in visual.security_elements] if visual else [],
        performance_risks=_build_performance_risk_summary(inp),
        remediation_steps=_build_remediation_steps(records),
    )


def _build_finding_records(inp: SummarizerInput) -> list[_FindingRecord]:
    records: list[_FindingRecord] = []
    records.extend(_domain_records(inp))
    records.extend(_header_gap_records(inp))
    records.extend(_cookie_records(inp))
    records.extend(_probe_records(inp))
    records.extend(_endpoint_exposure_records(inp))
    records.extend(_heuristic_records(inp))
    records.extend(_performance_records(inp))
    records.extend(_validator_records(inp))
    return _sort_records(records)


def _domain_records(inp: SummarizerInput) -> list[_FindingRecord]:
    records: list[_FindingRecord] = []
    domain = inp.domain_intel.email_security_domain or inp.domain_intel.domain

    for gap in inp.domain_intel.dns_gaps:
        record_type = gap.record_type.upper()
        assessment = getattr(gap, "assessment", "present" if gap.present else "missing")

        if record_type == "DKIM" and assessment == "not_confirmed":
            records.append(
                _FindingRecord(
                    title="DKIM Not Confirmed",
                    severity="low",
                    business_risk="Email authentication could not be confirmed from a selector-blind DNS check, so deliverability and spoofing protection still need verification.",
                    technical_detail=gap.detail or f"DKIM could not be confirmed for {domain}.",
                    source="domain",
                    evidence_level="heuristic",
                    evidence=[f"DNS proxy lookup for DKIM at {domain}: {gap.detail or 'not confirmed'}"],
                )
            )
            continue

        if gap.present or record_type == "MX":
            continue

        title = f"Missing {record_type}"
        business_risk = {
            "SPF": "Attackers may be able to spoof email from your domain more easily, increasing phishing risk.",
            "DMARC": "Without DMARC enforcement, spoofed email can reach users more easily and reduce trust in your domain.",
            "DNSSEC": "DNS answers are easier to tamper with, which can increase the risk of traffic being redirected or spoofed.",
            "DKIM": "Outgoing email may be harder for recipients to trust, which can hurt deliverability and authentication.",
        }.get(record_type, "A domain-level security control appears to be missing and should be reviewed.")
        records.append(
            _FindingRecord(
                title=title,
                severity="medium",
                business_risk=business_risk,
                technical_detail=gap.detail or f"{record_type} was not observed for {domain}.",
                source="domain",
                evidence_level="observed",
                evidence=[f"DNS query for {record_type} at {domain}: not found"],
            )
        )

    if inp.domain_intel.ssl_status != "valid":
        records.append(
            _FindingRecord(
                title="TLS Certificate Issue",
                severity="high",
                business_risk="Users may not be able to trust the site connection, which can block access or expose traffic to downgrade risk.",
                technical_detail=f"Observed TLS status: {inp.domain_intel.ssl_status}.",
                source="domain",
                evidence_level="observed",
                evidence=[f"TLS handshake status for {inp.domain_intel.domain}: {inp.domain_intel.ssl_status}"],
            )
        )

    for risk in inp.domain_intel.takeover_risks:
        records.append(
            _FindingRecord(
                title="Possible Subdomain Takeover",
                severity="high",
                business_risk="A dangling cloud-service mapping could allow an attacker to claim a subdomain under your namespace.",
                technical_detail=risk,
                source="domain",
                evidence_level="observed",
                evidence=[risk],
            )
        )

    return records


def _header_gap_records(inp: SummarizerInput) -> list[_FindingRecord]:
    records: list[_FindingRecord] = []
    for gap in inp.recon_output.header_gaps:
        if gap.header_name == "Content-Security-Policy (weak)":
            title = "Weak Content-Security-Policy"
        else:
            title = f"Missing {gap.header_name}"
        evidence = []
        if gap.url:
            evidence.append(f"Sampled response from {gap.url} missing or weakening {gap.header_name}")
        records.append(
            _FindingRecord(
                title=title,
                severity=gap.severity,
                business_risk=_header_business_risk(gap.header_name),
                technical_detail=gap.recommendation,
                source="header",
                evidence_level="observed",
                evidence=evidence,
            )
        )
    return records


def _cookie_records(inp: SummarizerInput) -> list[_FindingRecord]:
    records: list[_FindingRecord] = []
    for gap in inp.recon_output.cookie_gaps:
        missing = ", ".join(gap.missing_flags)
        records.append(
            _FindingRecord(
                title=f"Insecure Cookie: {gap.cookie_name}",
                severity=gap.severity,
                business_risk="A sensitive cookie without the right browser flags is easier to expose through mixed transport, script access, or cross-site request flows.",
                technical_detail=f"Cookie {gap.cookie_name} is missing {missing}.",
                source="header",
                evidence_level="observed",
                evidence=[f"Set-Cookie: {gap.cookie_name} from {gap.url} - missing {missing}"],
            )
        )
    return records


def _probe_records(inp: SummarizerInput) -> list[_FindingRecord]:
    if not inp.http_probe_output:
        return []

    records: list[_FindingRecord] = []
    for hit in inp.http_probe_output.hits:
        title = {
            "/.env": "Exposed .env File",
            "/.git/config": "Exposed Git Metadata",
            "/swagger.json": "Exposed API Schema",
            "/openapi.json": "Exposed API Schema",
            "/api-docs": "Exposed API Schema",
            "/graphql": "GraphQL Endpoint Responded",
            "/admin": "Administrative Surface Exposed",
            "/admin/login": "Administrative Surface Exposed",
            "/wp-admin": "Administrative Surface Exposed",
            "/.well-known/security.txt": "security.txt Published",
            "/robots.txt": "robots.txt Exposed",
        }.get(hit.path, hit.finding)
        records.append(
            _FindingRecord(
                title=title,
                severity=hit.severity,
                business_risk=_probe_business_risk(title),
                technical_detail=hit.finding,
                source="probe",
                evidence_level="observed",
                evidence=_probe_evidence(hit),
            )
        )
    return records


def _probe_evidence(hit) -> list[str]:
    evidence = [f"HTTP {hit.method} {hit.path} -> {hit.status_code} ({hit.content_type or 'unknown'})"]
    if hit.final_url:
        evidence.append(f"Final URL: {hit.final_url}")
    if hit.matched_signature:
        evidence.append(f"Matched signature: {hit.matched_signature}")
    return evidence


def _endpoint_exposure_records(inp: SummarizerInput) -> list[_FindingRecord]:
    strongest = [endpoint for endpoint in inp.recon_output.unprotected_endpoints if endpoint.confidence == "high"]
    if not strongest:
        return []

    protection_phrase = (
        "Protection appears partial, but"
        if inp.recon_output.protection_status in {"protected", "partially_protected"}
        else "Explicit rate limiting was not observed and"
    )
    evidence = [f"{endpoint.method} {endpoint.url}: {endpoint.reason}" for endpoint in strongest]
    return [
        _FindingRecord(
            title="Explicit Rate Limiting Not Observed",
            severity="medium",
            business_risk="Automated abuse may be easier if sensitive endpoints can be hit repeatedly without clear throttling signals.",
            technical_detail=f"{protection_phrase} {len(strongest)} endpoint(s) were still flagged with high-confidence exposure signals.",
            source="endpoint",
            evidence_level="observed",
            evidence=evidence,
        )
    ]


def _heuristic_records(inp: SummarizerInput) -> list[_FindingRecord]:
    if inp.mode != ScanMode.gap_analysis or not isinstance(inp.fuzzer_output, FuzzerOutputGapMode):
        return []

    records: list[_FindingRecord] = []
    for item in inp.fuzzer_output.vulnerability_map:
        if item.confidence == "low":
            continue
        if item.confidence == "medium" and not item.corroborated:
            continue

        if item.risk_category == "xss":
            title = "XSS Review Signal"
            business_risk = "This input path could deserve manual review for script injection if user-controlled content reaches unsafe rendering paths."
        elif item.risk_category == "sqli":
            title = "SQLi Review Signal"
            business_risk = "This input path could deserve manual review for unsafe query handling if backend validation is weak."
        elif item.risk_category == "cmdi":
            title = "Command Injection Review"
            business_risk = "This input path could deserve manual review if it reaches server-side command execution or file-processing flows."
        else:
            title = "Credential Stuffing Review"
            business_risk = "This authentication surface could deserve abuse-resistance review if repeated requests are not sufficiently throttled."

        severity = "medium" if item.confidence == "high" else "low"
        records.append(
            _FindingRecord(
                title=title,
                severity=severity,
                business_risk=business_risk,
                technical_detail=(
                    f"Field '{item.field_selector}' on '{item.endpoint}' was flagged as a {item.risk_category} review signal "
                    f"with {item.evidence_type} evidence."
                ),
                source="heuristic",
                evidence_level="heuristic",
                evidence=[f"{item.field_selector} -> {item.endpoint} ({item.risk_category}, {item.evidence_type})"],
            )
        )
    return records


def _performance_records(inp: SummarizerInput) -> list[_FindingRecord]:
    output = inp.performance_output
    if output.status == "unavailable" or output.stability_risk_score == "low":
        return []

    severity = "medium" if output.stability_risk_score == "medium" else output.stability_risk_score
    detail = output.stability_justification
    if output.at_risk_endpoints:
        top = output.at_risk_endpoints[0]
        detail = f"{output.stability_justification} Top endpoint: {top.url} at roughly {top.avg_response_ms} ms average response time."

    evidence = []
    for endpoint in output.at_risk_endpoints[:3]:
        evidence.append(f"{endpoint.method} {endpoint.url} averaged {endpoint.avg_response_ms} ms")

    return [
        _FindingRecord(
            title="Bot Load Exposure",
            severity=severity,
            business_risk="Automated traffic could degrade responsiveness or availability faster than expected on the sampled endpoints.",
            technical_detail=detail.strip(),
            source="performance",
            evidence_level="observed",
            evidence=evidence,
        )
    ]


def _validator_records(inp: SummarizerInput) -> list[_FindingRecord]:
    records: list[_FindingRecord] = []
    for output in inp.validator_outputs:
        if not output.exploit_confirmed:
            continue
        records.append(
            _FindingRecord(
                title="Exploit Visually Confirmed",
                severity="high",
                business_risk="A harmful behavior was visually confirmed during testing, which raises confidence that the issue is exploitable.",
                technical_detail=output.visual_description,
                source="validated",
                evidence_level="confirmed",
                evidence=[output.visual_description],
            )
        )
    return records


def _build_domain_gap_lines(inp: SummarizerInput) -> list[str]:
    lines: list[str] = []
    for gap in inp.domain_intel.dns_gaps:
        record_type = gap.record_type.upper()
        assessment = getattr(gap, "assessment", "present" if gap.present else "missing")
        if gap.present:
            continue
        if record_type == "SPF":
            lines.append("No SPF record - email spoofing protection appears incomplete.")
        elif record_type == "DMARC":
            lines.append("No DMARC record - spoofed email may be harder to reject consistently.")
        elif record_type == "DNSSEC":
            lines.append("No DNSSEC record - DNS responses do not appear to have integrity protection.")
        elif record_type == "DKIM" and assessment == "not_confirmed":
            lines.append("DKIM could not be confirmed via proxy-only DNS lookup - selector-aware validation is still needed.")
        elif record_type == "DKIM":
            lines.append("No DKIM record - outbound email authentication appears incomplete.")

    has_security_txt = bool(
        inp.http_probe_output
        and any(hit.path == "/.well-known/security.txt" for hit in inp.http_probe_output.hits)
    )
    if not has_security_txt:
        lines.append("No security.txt file observed - researchers and customers do not have a standard disclosure contact path.")
    return lines


def _build_performance_risk_summary(inp: SummarizerInput) -> str:
    output = inp.performance_output
    if output.status == "unavailable":
        return output.stability_justification or "Performance analysis was unavailable."
    if output.stability_risk_score == "low":
        return "No material runtime resilience concerns stood out in the sampled traffic."
    parts = [output.stability_justification]
    if output.at_risk_endpoints:
        top = output.at_risk_endpoints[0]
        parts.append(
            f"Top sampled exposure was {top.url} at about {top.avg_response_ms} ms average response time with estimated tolerance near {top.estimated_rps_tolerance} requests per second per worker."
        )
    return " ".join(part for part in parts if part).strip()


def _build_remediation_steps(records: list[_FindingRecord]) -> list[RemediationStep]:
    steps: list[RemediationStep] = []
    seen_titles: set[str] = set()
    for record in records:
        if record.title in seen_titles:
            continue
        seen_titles.add(record.title)
        steps.append(
            RemediationStep(
                finding_title=record.title,
                priority=_priority_for_record(record),
                action=_remediation_action(record),
            )
        )
    steps.sort(key=lambda item: (item.priority, item.finding_title))
    return steps


def _score_all_dimensions(records: list[_FindingRecord]) -> tuple[int, int, int]:
    infra_penalty = 0
    app_penalty = 0
    exposure_penalty = 0
    for record in records:
        infra_delta, app_delta, exposure_delta = _bucket_penalties_for_record(record)
        infra_penalty += infra_delta
        app_penalty += app_delta
        exposure_penalty += exposure_delta

    infrastructure_score = max(0, 100 - min(infra_penalty, settings.infrastructure_penalty_cap))
    application_score = max(0, 100 - min(app_penalty, settings.application_penalty_cap))
    exposure_score = max(0, 100 - min(exposure_penalty, settings.exposure_penalty_cap))
    return infrastructure_score, application_score, exposure_score


def _overall_score_from_dimensions(
    infrastructure_score: int,
    application_score: int,
    exposure_score: int,
) -> int:
    infra_utilization = min(
        1.0,
        max(0.0, (100 - infrastructure_score) / max(settings.infrastructure_penalty_cap, 1)),
    )
    app_utilization = min(
        1.0,
        max(0.0, (100 - application_score) / max(settings.application_penalty_cap, 1)),
    )
    exposure_utilization = min(
        1.0,
        max(0.0, (100 - exposure_score) / max(settings.exposure_penalty_cap, 1)),
    )

    deduction = (
        infra_utilization * (settings.infrastructure_weight * 100)
        + app_utilization * (settings.application_weight * 100)
        + exposure_utilization * (settings.exposure_weight * 100)
    )
    return max(0, 100 - int(round(deduction)))


def _bucket_penalties_for_record(record: _FindingRecord) -> tuple[int, int, int]:
    if record.title == "DKIM Not Confirmed":
        return (1, 0, 0)

    weights: dict[str, dict[str, tuple[int, int, int]]] = {
        "domain": {
            "critical": (18, 0, 0),
            "high": (12, 0, 0),
            "medium": (6, 0, 0),
            "low": (2, 0, 0),
            "info": (0, 0, 0),
        },
        "header": {
            "critical": (0, 18, 0),
            "high": (0, 14, 0),
            "medium": (0, 7, 0),
            "low": (0, 2, 0),
            "info": (0, 0, 0),
        },
        "endpoint": {
            "critical": (0, 16, 0),
            "high": (0, 12, 0),
            "medium": (0, 6, 0),
            "low": (0, 2, 0),
            "info": (0, 0, 0),
        },
        "heuristic": {
            "critical": (0, 8, 0),
            "high": (0, 5, 0),
            "medium": (0, 3, 0),
            "low": (0, 1, 0),
            "info": (0, 0, 0),
        },
        "performance": {
            "critical": (0, 20, 0),
            "high": (0, 14, 0),
            "medium": (0, 8, 0),
            "low": (0, 2, 0),
            "info": (0, 0, 0),
        },
        "probe": {
            "critical": (0, 50, 65),
            "high": (0, 25, 30),
            "medium": (0, 12, 14),
            "low": (0, 3, 4),
            "info": (0, 0, 0),
        },
        "validated": {
            "critical": (0, 48, 60),
            "high": (0, 40, 55),
            "medium": (0, 22, 28),
            "low": (0, 4, 6),
            "info": (0, 0, 0),
        },
    }
    return weights.get(record.source, {}).get(record.severity, (0, 0, 0))


def _risk_level_for_score(score: int, records: list[_FindingRecord]) -> str:
    if any(record.evidence_level == "confirmed" for record in records):
        return "high"
    if any(record.source == "probe" and record.severity == "critical" for record in records):
        return "high"
    if score < settings.high_risk_score_threshold:
        return "high"

    high_findings = sum(
        1
        for record in records
        if record.severity in {"high", "critical"} and record.evidence_level in {"observed", "confirmed"}
    )
    medium_findings = sum(
        1 for record in records if record.severity == "medium" and record.evidence_level in {"observed", "confirmed"}
    )
    if (
        score < settings.low_risk_score_threshold
        or high_findings >= settings.medium_risk_high_findings_threshold
        or medium_findings >= settings.medium_risk_medium_findings_threshold
    ):
        return "medium"
    return "low"


def _compute_score_confidence(records: list[_FindingRecord], html_was_truncated: bool) -> tuple[str, int]:
    observed_count = sum(1 for record in records if record.evidence_level in {"observed", "confirmed"})
    heuristic_count = sum(1 for record in records if record.evidence_level == "heuristic")
    if observed_count > 0 and heuristic_count == 0:
        confidence = "high"
        margin = settings.score_margin_high
    elif heuristic_count > observed_count:
        confidence = "low"
        margin = settings.score_margin_low
    else:
        confidence = "medium"
        margin = settings.score_margin_medium
    if html_was_truncated:
        margin += settings.score_margin_truncated_bump
    return confidence, margin


def _priority_for_record(record: _FindingRecord) -> int:
    if record.severity == "critical":
        return 1
    if record.title in {"Missing DMARC", "Missing SPF"}:
        return 1
    if record.title in {"Missing DNSSEC", "Bot Load Exposure", "Explicit Rate Limiting Not Observed", "Exploit Visually Confirmed"}:
        return 2
    if "Review" in record.title:
        return 4
    return 3


def _remediation_action(record: _FindingRecord) -> str:
    title = record.title
    if title == "Missing SPF":
        return "Publish an SPF policy for the primary sending domain and validate it with your email provider."
    if title == "Missing DMARC":
        return "Add a DMARC policy with reporting, then tighten enforcement after verifying legitimate senders."
    if title == "Missing DKIM":
        return "Configure selector-aware DKIM signing with your email provider and publish the matching DNS record."
    if title == "DKIM Not Confirmed":
        return "Verify DKIM with selector-aware DNS checks instead of relying on a proxy lookup."
    if title == "Missing DNSSEC":
        return "Enable DNSSEC at the registrar and authoritative DNS provider, then validate DS and DNSKEY publication."
    if title == "Exposed .env File":
        return "Block public access to deployment environment files, rotate any exposed secrets, and confirm the file is not web-accessible."
    if title == "Exposed Git Metadata":
        return "Block access to the .git directory at the web tier and redeploy from a clean artifact if repository metadata was exposed."
    if title == "Exposed API Schema":
        return "Restrict public API documentation and schema endpoints or gate them behind authentication where appropriate."
    if title == "GraphQL Endpoint Responded":
        return "Review GraphQL exposure, disable public introspection where not needed, and apply authentication and query controls."
    if title == "Weak Content-Security-Policy":
        return "Tighten the existing CSP by removing unsafe directives and replacing them with nonces or hashes where possible."
    if title.startswith("Missing "):
        header_name = title.replace("Missing ", "", 1)
        return f"Add and validate the {header_name} security header on the relevant application responses."
    if title.startswith("Insecure Cookie:"):
        return "Set Secure, HttpOnly, and SameSite on sensitive cookies and confirm the flags are present in production responses."
    if title == "Administrative Surface Exposed":
        return "Restrict administrative routes with authentication, network controls, or an access gateway instead of leaving them broadly reachable."
    if title == "Explicit Rate Limiting Not Observed":
        return "Add explicit throttling or abuse controls on the flagged endpoints and expose clear rate-limit behavior where appropriate."
    if title == "Bot Load Exposure":
        return "Reduce response cost on the flagged routes and add throttling, caching, or queueing to improve resilience under automation."
    if title == "Exploit Visually Confirmed":
        return "Patch the validated issue first, then re-test the exact exploit path to confirm the behavior is gone."
    if "XSS" in title:
        return "Review the flagged surface for unsafe output encoding and add context-appropriate escaping plus regression tests."
    if "SQLi" in title:
        return "Review the flagged surface for unsafe query construction and enforce parameterized access plus input validation."
    if "Command Injection" in title:
        return "Review any server-side command or file-processing path reachable from the flagged input and isolate it from raw user input."
    if "Credential Stuffing" in title:
        return "Add stronger login abuse controls such as account-based throttling, device heuristics, or step-up verification."
    if title == "TLS Certificate Issue":
        return "Repair the certificate deployment so browsers can establish a fully trusted HTTPS connection."
    if title == "Possible Subdomain Takeover":
        return "Review the dangling DNS target, remove unused mappings, or reclaim the backing cloud resource before the subdomain can be claimed."
    return "Review the finding and apply the closest configuration or code fix at the affected surface."


def _header_business_risk(header_name: str) -> str:
    if header_name == "Content-Security-Policy (weak)":
        return "A Content-Security-Policy is present but allows unsafe directives, reducing its protective value against XSS."
    if header_name == "Content-Security-Policy":
        return "If unsafe content reaches the page, browsers have fewer guardrails to block script execution."
    if header_name == "Strict-Transport-Security":
        return "Browsers have weaker protection against insecure transport downgrades and HTTPS stripping."
    if header_name == "X-Frame-Options":
        return "The page may be easier to embed in malicious frames for clickjacking-style abuse."
    if header_name == "X-Content-Type-Options":
        return "Browsers have less protection against MIME-type confusion when handling responses."
    if header_name == "Permissions-Policy":
        return "Browser capabilities may be less constrained than necessary for the page."
    return "A useful browser-side security control appears to be missing from sampled responses."


def _probe_business_risk(title: str) -> str:
    if title == "Exposed .env File":
        return "Deployment secrets or internal configuration could be exposed directly to visitors."
    if title == "Exposed Git Metadata":
        return "Repository metadata can reveal internal structure, remote origins, and deployment details."
    if title == "Exposed API Schema":
        return "Public schema or docs endpoints can expose the internal API surface and make abuse paths easier to enumerate."
    if title == "GraphQL Endpoint Responded":
        return "A publicly reachable GraphQL endpoint increases surface area and may require tighter authentication or query controls."
    if title == "Administrative Surface Exposed":
        return "A reachable admin surface increases the likelihood of brute-force, phishing, or misconfiguration abuse."
    if title == "robots.txt Exposed":
        return "robots.txt can disclose paths that are useful for reconnaissance."
    return "A publicly reachable endpoint exposed potentially sensitive implementation details."


def _owasp_for_record(record: _FindingRecord) -> str | None:
    title = record.title
    if record.source == "domain" and any(token in title for token in ("DNS", "DKIM", "SPF", "DMARC", "TLS", "Takeover")):
        return "A05:2021 - Security Misconfiguration"
    if record.source == "header" and any(token in title for token in ("Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Permissions-Policy")):
        return "A05:2021 - Security Misconfiguration"
    if "Cookie" in title:
        return "A02:2021 - Cryptographic Failures"
    if "XSS" in title or "SQLi" in title or "Command Injection" in title or title == "Exploit Visually Confirmed":
        return "A03:2021 - Injection"
    if "Credential Stuffing" in title:
        return "A07:2021 - Identification and Authentication Failures"
    if "Rate Limiting" in title or "Bot Load" in title:
        return "A04:2021 - Insecure Design"
    if record.source == "probe":
        return "A05:2021 - Security Misconfiguration"
    return None


def _dedupe_records(records: list[_FindingRecord]) -> list[_FindingRecord]:
    deduped: dict[tuple[str, str], _FindingRecord] = {}
    for record in records:
        key = (record.title, record.technical_detail)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = record
            continue
        if _severity_rank(record.severity) > _severity_rank(existing.severity):
            deduped[key] = record
            continue
        for evidence in record.evidence:
            if evidence not in existing.evidence:
                existing.evidence.append(evidence)
    return _sort_records(list(deduped.values()))


def _sort_records(records: list[_FindingRecord]) -> list[_FindingRecord]:
    return sorted(records, key=lambda record: (-_severity_rank(record.severity), record.title, record.technical_detail))


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(value, 0)
