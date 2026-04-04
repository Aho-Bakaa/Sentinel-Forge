from schemas.shared import NetworkRequest


def fingerprint_tech_stack(network_requests: list[NetworkRequest]) -> list[str]:
    signals: set[str] = set()

    for request in network_requests:
        headers = {str(k).lower(): str(v) for k, v in request.response_headers.items()}

        powered_by = headers.get("x-powered-by", "").lower()
        if "express" in powered_by:
            signals.add("Node.js/Express")
        if "php" in powered_by:
            signals.add("PHP")

        server = headers.get("server", "").lower()
        if "nginx" in server:
            signals.add("Nginx")
        if "apache" in server:
            signals.add("Apache")

        if any(name.startswith("x-vercel-") for name in headers):
            signals.add("Vercel/Next.js")
        if any(name.startswith("x-amzn-") or name.startswith("x-amz-") for name in headers):
            signals.add("AWS")
        if "cf-ray" in headers:
            signals.add("Cloudflare")

        cookie_text = "\n".join(
            value for key, value in headers.items() if key == "set-cookie"
        ).lower()
        if "phpsessid" in cookie_text:
            signals.add("PHP Sessions")
        if "jsessionid" in cookie_text:
            signals.add("Java/Tomcat")
        if "__stripe_" in cookie_text:
            signals.add("Stripe")
        if "_hjid" in cookie_text or "_ga" in cookie_text:
            signals.add("Analytics/Hotjar/GA")

    return sorted(signals)
