from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from playwright.async_api import Browser, Page, Playwright, Request, Response, async_playwright

from core.config import settings
from schemas.agent2_schemas import PlaywrightCommand
from schemas.shared import NetworkRequest
from utils.screenshot import png_to_b64


@dataclass(frozen=True)
class BrowserVariant:
    engine: str
    headless: bool
    name: str
    channel: str | None = None


class BrowserNavigationError(RuntimeError):
    def __init__(self, classification: str, variant_name: str, url: str, original_error: Exception):
        message = f"{classification}: failed to navigate to {url} using {variant_name}: {original_error}"
        super().__init__(message)
        self.classification = classification
        self.variant_name = variant_name
        self.url = url
        self.original_error = original_error


def _parse_browser_variant(value: str) -> BrowserVariant:
    text = value.strip().lower()
    headless = "headful" not in text
    channel = None
    if text.startswith("chrome"):
        engine = "chromium"
        channel = "chrome"
    elif text.startswith("msedge") or text.startswith("edge"):
        engine = "chromium"
        channel = "msedge"
    elif text.startswith("firefox"):
        engine = "firefox"
    elif text.startswith("webkit"):
        engine = "webkit"
    else:
        engine = "chromium"
    return BrowserVariant(engine=engine, headless=headless, name=text, channel=channel)


def _should_retry_with_browser_fallback(error_text: str) -> bool:
    normalized = str(error_text).lower()
    return any(marker in normalized for marker in settings.browser_retry_error_markers)


class BrowserSession:
    def __init__(self, target_url: str) -> None:
        self.target_url = target_url
        self.network_requests: list[NetworkRequest] = []
        self.html_was_truncated = False
        self.navigation_error_classification: str | None = None

        self.page: Optional[Page] = None
        self._browser: Optional[Browser] = None
        self._browser_context: Optional[Any] = None
        self._playwright: Optional[Playwright] = None

        variants = [_parse_browser_variant(item) for item in settings.browser_fallback_order]
        if not settings.browser_allow_headful_fallback:
            variants = [item for item in variants if item.headless]
        self._variants: tuple[BrowserVariant, ...] = tuple(variants or [_parse_browser_variant("chromium-headless")])
        self._active_variant_index = 0
        self._active_variant = self._variants[0]

    async def __aenter__(self) -> "BrowserSession":
        self._playwright = await async_playwright().start()
        await self._launch_active_variant()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self._close_browser_handles()
        if self._playwright:
            await self._playwright.stop()

    async def _launch_active_variant(self) -> None:
        await self._close_browser_handles()
        launcher = getattr(self._playwright, self._active_variant.engine)
        launch_kwargs = {
            "headless": self._active_variant.headless,
            "args": ["--no-sandbox", "--disable-dev-shm-usage"],
        }
        if self._active_variant.channel:
            launch_kwargs["channel"] = self._active_variant.channel

        self._browser = await launcher.launch(**launch_kwargs)
        self._browser_context = await self._browser.new_context(ignore_https_errors=False)
        self.page = await self._browser_context.new_page()
        await self.page.set_viewport_size({"width": 1280, "height": 900})
        self.page.on("response", self._on_response)

    async def _close_browser_handles(self) -> None:
        if self._browser_context:
            try:
                await self._browser_context.close()
            except Exception:
                pass
            self._browser_context = None
        if self._browser:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None
        self.page = None

    async def _switch_to_next_variant(self) -> bool:
        if self._active_variant_index >= len(self._variants) - 1:
            return False
        self._active_variant_index += 1
        self._active_variant = self._variants[self._active_variant_index]
        await self._launch_active_variant()
        return True

    async def safe_goto(self, url: str) -> None:
        last_error: Exception | None = None
        while True:
            try:
                await self._goto_with_wait_strategies(url)
                self.navigation_error_classification = None
                return
            except Exception as exc:
                last_error = exc
                if _should_retry_with_browser_fallback(str(exc)) and await self._switch_to_next_variant():
                    continue
                classification = "protocol_or_browser_block" if _should_retry_with_browser_fallback(str(exc)) else "navigation_failed"
                self.navigation_error_classification = classification
                raise BrowserNavigationError(classification, self._active_variant.name, url, exc) from exc

    async def _goto_with_wait_strategies(self, url: str) -> None:
        timeout_ms = min(max(settings.scan_timeout_seconds * 1000, 5000), settings.browser_navigation_timeout_ms)
        try:
            await self.page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            return
        except Exception:
            pass

        try:
            await self.page.goto(url, wait_until="load", timeout=timeout_ms)
            return
        except Exception:
            pass

        await self.page.goto(url, timeout=max(timeout_ms // 2, 5000))

    async def _on_response(self, response: Response) -> None:
        try:
            request: Request = response.request
            timing = request.timing
            self.network_requests.append(
                NetworkRequest(
                    url=response.url,
                    method=request.method,
                    request_headers=dict(request.headers),
                    response_headers=dict(response.headers),
                    status_code=response.status,
                    timing_ms=float(timing.get("responseEnd", 0.0)),
                    ttfb_ms=float(timing.get("responseStart", 0.0)),
                )
            )
        except Exception:
            pass

    async def get_cleaned_html(self) -> str:
        try:
            tree = await self.page.accessibility.snapshot()
            if tree:
                raw = _flatten_a11y_tree(tree)
                self.html_was_truncated = len(raw) > settings.html_char_limit
                return raw[: settings.html_char_limit]
        except Exception:
            pass

        try:
            raw = await self.page.evaluate(
                """
                () => {
                    const tags = ['form', 'input', 'button', 'select', 'textarea', 'label'];
                    const elements = tags.flatMap(tag => [...document.querySelectorAll(tag)]);
                    const unique = [...new Map(elements.map(el => [el, el])).values()];
                    return unique.map(el => el.outerHTML).join('\\n');
                }
                """
            )
            raw = raw or ""
            self.html_was_truncated = len(raw) > settings.html_char_limit
            return raw[: settings.html_char_limit]
        except Exception:
            self.html_was_truncated = False
            return ""

    async def take_screenshot_b64(self, full_page: bool = False) -> str:
        png_bytes = await self.page.screenshot(full_page=full_page)
        return png_to_b64(png_bytes)

    async def execute_playwright_command(
        self,
        cmd: PlaywrightCommand,
        fill_value: Optional[str] = None,
    ) -> bool:
        try:
            action = cmd.action.lower()
            if action == "goto":
                await self.safe_goto(cmd.value or self.target_url)
            elif action == "fill":
                resolved_value = fill_value if fill_value is not None else cmd.value
                if not cmd.selector or resolved_value in (None, ""):
                    return False
                await self.page.fill(cmd.selector, resolved_value)
            elif action == "click":
                if not cmd.selector:
                    return False
                await self.page.click(cmd.selector)
            elif action == "press":
                if not cmd.selector or not cmd.value:
                    return False
                await self.page.press(cmd.selector, cmd.value)
            else:
                return False
            return True
        except Exception:
            return False

    def last_ttfb_ms(self) -> float:
        if self.network_requests:
            return self.network_requests[-1].ttfb_ms
        return 0.0

    def ttfb_since(self, start_index: int) -> float:
        recent = self.network_requests[start_index:]
        if not recent:
            return 0.0
        non_static = [request for request in recent if not _is_static_url(request.url)]
        candidates = non_static or recent
        return max(request.ttfb_ms for request in candidates)


def _flatten_a11y_tree(node: dict, depth: int = 0) -> str:
    relevant_roles = {
        "textbox",
        "searchbox",
        "combobox",
        "listbox",
        "checkbox",
        "radio",
        "button",
        "link",
        "form",
        "group",
        "menuitem",
        "option",
        "spinbutton",
        "slider",
        "switch",
        "tab",
    }
    role = node.get("role", "")
    name = node.get("name", "")
    value = node.get("value", "")
    placeholder = node.get("placeholder", "")

    lines = []
    if role in relevant_roles:
        parts = [f"[{role}]"]
        if name:
            parts.append(f'name="{name}"')
        if placeholder:
            parts.append(f'placeholder="{placeholder}"')
        if value:
            parts.append(f'value="{value}"')
        lines.append("  " * depth + " ".join(parts))

    for child in node.get("children", []):
        child_text = _flatten_a11y_tree(child, depth + 1)
        if child_text:
            lines.append(child_text)
    return "\n".join(lines)


def _is_static_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return path.endswith(settings.performance_static_suffixes)
