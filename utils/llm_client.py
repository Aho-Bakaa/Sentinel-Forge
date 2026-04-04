import asyncio
import base64
import json
import random

import google.generativeai as genai
from groq import AsyncGroq

from core.config import settings


_groq = AsyncGroq(api_key=settings.groq_api_key)
genai.configure(api_key=settings.google_api_key)


class LLMParseError(Exception):
    """Raised when an LLM response cannot be parsed as JSON after retries."""


async def groq_json_call(
    system_prompt: str,
    user_content: str,
    model: str | None = None,
) -> dict:
    """
    Calls Groq with JSON mode enforced.

    Behavior:
    - Retries transient transport failures such as rate limits or timeouts.
    - Retries once on invalid JSON by asking the model to correct its previous output.
    - Raises LLMParseError after repeated JSON failures.
    """
    base_messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_content},
    ]

    model_name = model or settings.groq_model_name

    for transport_attempt in range(settings.groq_transport_attempts):
        messages = list(base_messages)

        try:
            for parse_attempt in range(settings.llm_json_parse_attempts):
                response = await _groq.chat.completions.create(
                    model=model_name,
                    messages=messages,
                    response_format={"type": "json_object"},
                    temperature=settings.llm_temperature,
                )
                raw = response.choices[0].message.content or "{}"

                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    if parse_attempt == settings.llm_json_parse_attempts - 1:
                        raise LLMParseError(
                            f"Groq returned invalid JSON after {settings.llm_json_parse_attempts} attempts. Raw: {raw[:500]}"
                        )

                    messages.append({"role": "assistant", "content": raw})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Your previous response was not valid JSON. "
                                "Respond with only the JSON object, with no prose, markdown, or code fences."
                            ),
                        }
                    )

        except LLMParseError:
            raise
        except Exception as exc:
            if transport_attempt < settings.groq_transport_attempts - 1 and _is_retryable_llm_error(exc):
                await asyncio.sleep(_transport_backoff_seconds(transport_attempt))
                continue
            raise

    raise RuntimeError("Groq call failed unexpectedly without raising a terminal exception.")


async def gemini_vision_call(
    system_prompt: str,
    before_b64: str,
    after_b64: str,
    user_text: str,
) -> dict:
    """
    Call Gemini 2.5 Flash with two screenshots and a text prompt.
    Retries transient transport failures and invalid JSON.
    Raises LLMParseError after repeated JSON failures.
    """
    model = genai.GenerativeModel(
        model_name=settings.gemini_model_name,
        system_instruction=system_prompt,
        generation_config=genai.GenerationConfig(
            response_mime_type="application/json",
            temperature=settings.llm_temperature,
        ),
    )

    before_bytes = base64.b64decode(before_b64)
    after_bytes = base64.b64decode(after_b64)

    for transport_attempt in range(settings.gemini_transport_attempts):
        try:
            needs_correction = False
            for parse_attempt in range(settings.llm_json_parse_attempts):
                contents = [
                    {"mime_type": "image/png", "data": before_bytes},
                    {"mime_type": "image/png", "data": after_bytes},
                    user_text,
                ]
                if needs_correction:
                    contents.append(
                        "Your previous response was not valid JSON. "
                        "Respond with only the JSON object, with no prose, markdown, or code fences."
                    )

                response = await asyncio.to_thread(model.generate_content, contents)
                raw = response.text

                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    needs_correction = True
                    if parse_attempt == settings.llm_json_parse_attempts - 1:
                        raise LLMParseError(
                            f"Gemini returned invalid JSON after {settings.llm_json_parse_attempts} attempts. Raw: {raw[:500]}"
                        )

        except LLMParseError:
            raise
        except Exception as exc:
            if transport_attempt < settings.gemini_transport_attempts - 1 and _is_retryable_llm_error(exc):
                await asyncio.sleep(_transport_backoff_seconds(transport_attempt))
                continue
            raise

    raise RuntimeError("Gemini vision call failed unexpectedly without raising a terminal exception.")


async def gemini_image_json_call(
    system_prompt: str,
    image_b64: str,
    user_text: str,
) -> dict:
    """
    Call Gemini 2.5 Flash with one screenshot and a text prompt.
    Retries transient transport failures and invalid JSON.
    Raises LLMParseError after repeated JSON failures.
    """
    model = genai.GenerativeModel(
        model_name=settings.gemini_model_name,
        system_instruction=system_prompt,
        generation_config=genai.GenerationConfig(
            response_mime_type="application/json",
            temperature=settings.llm_temperature,
        ),
    )

    image_bytes = base64.b64decode(image_b64)

    for transport_attempt in range(settings.gemini_transport_attempts):
        try:
            needs_correction = False
            for parse_attempt in range(settings.llm_json_parse_attempts):
                contents = [
                    {"mime_type": "image/png", "data": image_bytes},
                    user_text,
                ]
                if needs_correction:
                    contents.append(
                        "Your previous response was not valid JSON. "
                        "Respond with only the JSON object, with no prose, markdown, or code fences."
                    )

                response = await asyncio.to_thread(model.generate_content, contents)
                raw = response.text

                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    needs_correction = True
                    if parse_attempt == settings.llm_json_parse_attempts - 1:
                        raise LLMParseError(
                            f"Gemini returned invalid JSON after {settings.llm_json_parse_attempts} attempts. Raw: {raw[:500]}"
                        )

        except LLMParseError:
            raise
        except Exception as exc:
            if transport_attempt < settings.gemini_transport_attempts - 1 and _is_retryable_llm_error(exc):
                await asyncio.sleep(_transport_backoff_seconds(transport_attempt))
                continue
            raise

    raise RuntimeError("Gemini image call failed unexpectedly without raising a terminal exception.")


def _is_retryable_llm_error(exc: Exception) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in settings.llm_retry_markers)


def _transport_backoff_seconds(attempt: int) -> float:
    base = 1.5 * (2 ** attempt)
    jitter = random.uniform(0.0, 0.4)
    return base + jitter
