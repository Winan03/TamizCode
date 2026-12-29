"""HTTP client for local Ollama inference with retries, timeouts, and JSON extraction."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Optional

import requests

DEFAULT_OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL_NAME = "tamizcode-v2"

REQUIRED_KEYS = {
    "is_vulnerable",
    "category",
    "severity",
    "technical_analysis",
    "plain_explanation",
    "patched_code",
}


@dataclass(frozen=True)
class OllamaConfig:
    """Configuration for Ollama ``/api/chat`` requests."""

    url: str = DEFAULT_OLLAMA_URL
    model: str = DEFAULT_MODEL_NAME
    num_ctx: int = 2048
    temperature: float = 0.0
    num_predict: int = 1536
    timeout_s: float = 300.0
    max_retries: int = 3
    retry_backoff_s: float = 1.5


@dataclass
class OllamaAuditResult:
    """Structured response from auditing a code unit with Ollama."""

    raw_content: str
    parsed: Optional[dict[str, Any]]
    json_valid: bool
    is_vulnerable: Optional[bool]
    category: str
    severity: str
    technical_analysis: str
    plain_explanation: str
    raw_patched_code: str
    elapsed_s: float
    tok_per_s: float
    error: Optional[str] = None


def extract_json_block(text: str) -> Optional[dict[str, Any]]:
    """Extract and parse the JSON payload returned after ``<think>...</think>``."""
    cleaned = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    candidate = fence.group(1) if fence else None
    if not candidate:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start != -1 and end > start:
            candidate = cleaned[start : end + 1]
    if not candidate:
        return None
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def build_audit_prompt(unit_code: str, context: str = "", language: str = "python") -> str:
    """Build the standardized TamizCode audit prompt for any supported language."""
    lang_tag = "typescript" if language == "tsx" else (language or "python")
    context_block = f"[CONTEXTO IMPORTADO]\n```{lang_tag}\n{context}\n```\n\n" if context else ""
    return (
        f"Audita el siguiente fragmento en {lang_tag}:\n\n"
        f"{context_block}"
        f"[FUNCIÓN A AUDITAR]\n```{lang_tag}\n{unit_code}\n```"
    )


class OllamaClient:
    """Resilient HTTP client for ``http://localhost:11434/api/chat``."""

    def __init__(
        self,
        config: Optional[OllamaConfig] = None,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.config = config or OllamaConfig()
        self.session = session or requests.Session()

    def chat_with_retries(self, prompt: str) -> tuple[dict[str, Any], float]:
        """Send a chat completion request with exponential backoff retries."""
        payload = {
            "model": self.config.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {
                "temperature": self.config.temperature,
                "num_ctx": self.config.num_ctx,
                "num_predict": self.config.num_predict,
            },
        }

        last_exc: Optional[Exception] = None
        attempts = max(1, self.config.max_retries)
        for attempt in range(1, attempts + 1):
            t0 = time.perf_counter()
            try:
                resp = self.session.post(
                    self.config.url,
                    json=payload,
                    timeout=self.config.timeout_s,
                )
                elapsed = time.perf_counter() - t0
                if resp.status_code in {429, 500, 502, 503, 504} and attempt < attempts:
                    time.sleep(self.config.retry_backoff_s * attempt)
                    continue
                resp.raise_for_status()
                return resp.json(), elapsed
            except (requests.Timeout, requests.ConnectionError, requests.HTTPError) as exc:
                last_exc = exc
                if attempt >= attempts:
                    break
                time.sleep(self.config.retry_backoff_s * attempt)
            except requests.RequestException as exc:
                last_exc = exc
                break

        raise RuntimeError(
            f"Error al consultar Ollama ({self.config.url}) tras {attempts} intentos: {last_exc}"
        ) from last_exc

    def audit_unit(
        self, unit_code: str, context: str = "", language: str = "python"
    ) -> OllamaAuditResult:
        """Audit a single code unit and normalize the model JSON response."""
        prompt = build_audit_prompt(unit_code, context, language=language)
        try:
            data, elapsed = self.chat_with_retries(prompt)
        except Exception as exc:
            return OllamaAuditResult(
                raw_content="",
                parsed=None,
                json_valid=False,
                is_vulnerable=None,
                category="ERROR",
                severity="ERROR",
                technical_analysis="",
                plain_explanation="",
                raw_patched_code="",
                elapsed_s=0.0,
                tok_per_s=0.0,
                error=str(exc),
            )

        content = str(data.get("message", {}).get("content", ""))
        eval_count = data.get("eval_count", 0) or 0
        eval_dur = (data.get("eval_duration", 1) or 1) / 1e9
        tps = eval_count / eval_dur if eval_dur > 0 else 0.0

        parsed = extract_json_block(content)
        json_valid = isinstance(parsed, dict) and REQUIRED_KEYS.issubset(parsed.keys())
        vulnerable: Optional[bool] = bool(parsed["is_vulnerable"]) if json_valid else None
        category = str(parsed.get("category", "INVALID")).strip() if json_valid else "INVALID"
        severity = str(parsed.get("severity", "INVALID")).strip() if json_valid else "INVALID"

        if vulnerable and category.upper() == "NONE":
            vulnerable = False

        return OllamaAuditResult(
            raw_content=content,
            parsed=parsed,
            json_valid=json_valid,
            is_vulnerable=vulnerable,
            category=category,
            severity=severity,
            technical_analysis=str(parsed.get("technical_analysis", "")).strip() if json_valid else "",
            plain_explanation=str(parsed.get("plain_explanation", "")).strip() if json_valid else "",
            raw_patched_code=str(parsed.get("patched_code") or "") if json_valid else "",
            elapsed_s=round(elapsed, 2),
            tok_per_s=round(tps, 1),
        )
