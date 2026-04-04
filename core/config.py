from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    groq_api_key: str = ""
    google_api_key: str = ""
    authorized_testing_confirmed: bool = False
    scan_timeout_seconds: int = 120

    groq_model_name: str = "llama-3.3-70b-versatile"
    gemini_model_name: str = "gemini-2.5-flash"
    llm_temperature: float = 0.1
    groq_transport_attempts: int = 3
    gemini_transport_attempts: int = 3
    llm_json_parse_attempts: int = 2
    llm_retry_markers: tuple[str, ...] = (
        "rate limit",
        "429",
        "timeout",
        "timed out",
        "connection",
        "temporar",
        "overloaded",
        "unavailable",
        "service unavailable",
        "too many requests",
    )

    browser_fallback_order: tuple[str, ...] = (
        "chromium-headless",
        "chrome-headless",
        "msedge-headless",
        "chromium-headful",
    )
    browser_allow_headful_fallback: bool = True
    browser_retry_error_markers: tuple[str, ...] = (
        "err_http2_protocol_error",
        "err_http_response_code_failure",
        "target closed",
        "browser has been closed",
    )
    browser_navigation_timeout_ms: int = 45000
    browser_post_action_wait_ms: int = 1500
    html_char_limit: int = 8000
    inline_visual_timeout_seconds: float = 60.0

    request_dedup_max_count: int = 40

    http_probe_timeout_seconds: float = 5.0
    http_probe_similarity_threshold: float = 0.92
    http_probe_paths: tuple[str, ...] = (
        "/.env",
        "/.git/config",
        "/admin",
        "/admin/login",
        "/wp-admin",
        "/swagger.json",
        "/openapi.json",
        "/api-docs",
        "/graphql",
        "/.well-known/security.txt",
        "/robots.txt",
    )
    http_probe_env_markers: tuple[str, ...] = (
        "database_url=",
        "secret_key=",
        "api_key=",
        "access_token=",
        "jwt_secret=",
    )
    http_probe_git_markers: tuple[str, ...] = (
        "[core]",
        "repositoryformatversion",
        "[remote \"origin\"]",
        "[branch \"",
    )
    http_probe_api_docs_html_markers: tuple[str, ...] = (
        "swagger ui",
        "redoc",
        "openapi",
        "rapidoc",
    )
    http_probe_security_txt_markers: tuple[str, ...] = (
        "contact:",
        "expires:",
        "policy:",
        "acknowledgments:",
    )
    http_probe_admin_markers: tuple[str, ...] = (
        "login",
        "password",
        "username",
        "admin",
        "dashboard",
        "wordpress",
        "wp-admin",
    )
    http_probe_admin_paths: tuple[str, ...] = (
        "/admin",
        "/admin/login",
        "/wp-admin",
        "/login",
    )
    http_probe_admin_body_markers: tuple[str, ...] = (
        "login",
        "password",
        "username",
        "admin panel",
        "dashboard",
        "wordpress",
        "wp-admin",
    )
    http_probe_security_checkpoint_markers: tuple[str, ...] = (
        "security checkpoint",
        "verify you are human",
        "verify you're human",
        "attention required",
        "captcha",
        "bot check",
        "challenge-platform",
        "are you human",
        "access denied",
        "just a moment",
    )

    perimeter_protection_markers: tuple[str, ...] = (
        "cloudflare",
        "captcha",
        "turnstile",
        "bot",
        "waf",
        "akamai",
        "sucuri",
    )
    cookie_sensitive_name_tokens: tuple[str, ...] = (
        "session",
        "auth",
        "token",
        "jwt",
        "sid",
    )

    performance_rate_limit_headers: tuple[str, ...] = (
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "retry-after",
    )
    performance_cache_control_header: str = "cache-control"
    performance_data_heavy_hints: tuple[str, ...] = (
        "/api/",
        "/search",
        "/query",
        "/graphql",
        "/products",
        "/catalog",
        "/repos",
    )
    performance_static_suffixes: tuple[str, ...] = (
        ".js",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".woff",
        ".woff2",
        ".ttf",
        ".ico",
        ".map",
        ".webp",
    )
    performance_data_heavy_response_ms_threshold: float = 250.0
    performance_at_risk_ttfb_ms_threshold: float = 200.0
    performance_high_response_ms_threshold: float = 300.0
    performance_critical_response_ms_threshold: float = 500.0

    domain_takeover_suffixes: tuple[tuple[str, str], ...] = Field(
        default_factory=lambda: (
            ("s3.amazonaws.com", "AWS S3"),
            ("azurewebsites.net", "Azure Web Apps"),
            ("github.io", "GitHub Pages"),
            ("netlify.app", "Netlify"),
            ("vercel.app", "Vercel"),
            ("herokussl.com", "Heroku"),
            ("herokudns.com", "Heroku"),
            ("readthedocs.io", "ReadTheDocs"),
            ("surge.sh", "Surge"),
        )
    )
    hosting_cname_signals: tuple[tuple[str, str], ...] = Field(
        default_factory=lambda: (
            ("cloudflare.net", "Cloudflare"),
            ("cloudfront.net", "AWS CloudFront"),
            ("fastly.net", "Fastly"),
            ("akamaiedge.net", "Akamai"),
            ("azureedge.net", "Azure CDN"),
            ("googleusercontent.com", "Google Cloud"),
        )
    )
    hosting_cloudflare_ip_prefixes: tuple[str, ...] = (
        "104.16.",
        "104.17.",
        "104.18.",
        "104.19.",
        "104.20.",
        "104.21.",
        "172.64.",
        "172.65.",
        "172.66.",
        "172.67.",
        "172.68.",
        "172.69.",
        "172.70.",
        "172.71.",
    )
    registrable_multi_part_suffixes: tuple[str, ...] = (
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "co.in",
        "firm.in",
        "net.in",
        "org.in",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "com.br",
        "com.mx",
        "co.jp",
        "com.sg",
    )

    visual_fallback_search_tokens: tuple[str, ...] = (
        "searchbox",
        "placeholder=\"search",
        "search for",
    )
    visual_fallback_auth_tokens: tuple[str, ...] = (
        "password",
        "sign up",
        "signup",
        "register",
        "confirm password",
    )
    visual_fallback_signup_tokens: tuple[str, ...] = (
        "sign up",
        "signup",
        "register",
        "confirm password",
    )
    visual_fallback_generic_form_tokens: tuple[str, ...] = (
        "<form",
        "[form]",
        "textbox",
    )
    visual_fallback_captcha_tokens: tuple[str, ...] = (
        "turnstile",
        "captcha",
        "recaptcha",
        "hcaptcha",
    )
    visual_fallback_search_confidence: float = 0.7
    visual_fallback_field_confidence: float = 0.7
    visual_fallback_auth_form_confidence: float = 0.7
    visual_fallback_unknown_form_confidence: float = 0.5
    visual_fallback_captcha_confidence: float = 0.7
    visual_fallback_security_element_confidence: float = 0.7

    infrastructure_weight: float = 0.25
    application_weight: float = 0.45
    exposure_weight: float = 0.30
    infrastructure_penalty_cap: int = 40
    application_penalty_cap: int = 50
    exposure_penalty_cap: int = 60
    score_margin_high: int = 3
    score_margin_medium: int = 7
    score_margin_low: int = 12
    score_margin_truncated_bump: int = 3
    high_risk_score_threshold: int = 70
    low_risk_score_threshold: int = 85
    medium_risk_high_findings_threshold: int = 2
    medium_risk_medium_findings_threshold: int = 3

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
