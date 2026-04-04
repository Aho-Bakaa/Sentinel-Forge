def parse_csp_strictness(csp_value: str) -> dict:
    if not csp_value:
        return {"level": "none", "issues": ["header missing"]}

    directives: dict[str, list[str]] = {}
    for chunk in csp_value.split(";"):
        part = chunk.strip()
        if not part:
            continue
        tokens = [token for token in part.split() if token]
        if not tokens:
            continue
        directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]

    issues: list[str] = []
    target_directives = ["script-src", "default-src"]
    for name in target_directives:
        values = directives.get(name, [])
        if "'unsafe-inline'" in values:
            issues.append("unsafe-inline in script-src")
        if "'unsafe-eval'" in values:
            issues.append("unsafe-eval in script-src")
        if "*" in values:
            issues.append("wildcard source in default-src")
        if "http:" in values:
            issues.append("http: scheme source allowed")
        if name == "script-src" and "data:" in values:
            issues.append("data: allowed in script-src")

    has_nonce_or_hash = False
    for values in directives.values():
        if any(token.startswith("'nonce-") or token.startswith("'sha") for token in values):
            has_nonce_or_hash = True
            break

    if not directives:
        return {"level": "none", "issues": ["header missing"]}
    if issues and has_nonce_or_hash:
        return {"level": "moderate", "issues": issues}
    if issues:
        return {"level": "weak", "issues": issues}
    if has_nonce_or_hash:
        return {"level": "strict", "issues": []}
    return {"level": "moderate", "issues": []}
