"""
Ollama LLM wrapper.

Connects to locally running Ollama instance.
All inference stays on-device (RTX 4060 8GB).
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from langchain_ollama import OllamaLLM

from config.settings import OLLAMA_BASE_URL, OLLAMA_MODEL

SYSTEM_PROMPT = (
    "You are SENTINEL, an autonomous cybersecurity incident response AI. "
    "You analyze security events, assess threats, and generate actionable "
    "incident response playbooks following NIST SP 800-61. "
    "Be precise, factual, and concise. Never fabricate information. "
    "When asked for JSON output, respond ONLY with valid JSON."
)


def get_llm(
    model: str = OLLAMA_MODEL,
    temperature: float = 0.0,
    force_json: bool = False,
) -> OllamaLLM:
    """Get a configured Ollama LLM instance. Temperature 0 = deterministic."""
    kwargs: dict[str, Any] = dict(
        model=model,
        base_url=OLLAMA_BASE_URL,
        temperature=temperature,
        num_predict=4096,
    )
    if force_json:
        kwargs["format"] = "json"  # Ollama native JSON mode
    return OllamaLLM(**kwargs)


def llm_invoke(prompt: str, model: str = OLLAMA_MODEL) -> str:
    """Simple invoke: prompt in, text out. Prepends system prompt."""
    llm = get_llm(model=model)
    full_prompt = f"[INST] {SYSTEM_PROMPT}\n\n{prompt} [/INST]"
    return llm.invoke(full_prompt)


def llm_invoke_json(prompt: str, model: str = OLLAMA_MODEL) -> dict[str, Any]:
    """
    Invoke LLM with JSON forcing and parse the response.
    Uses Ollama's native format=json to guarantee valid JSON output.
    Falls back to text-mode extraction if JSON mode fails.
    """
    # Try with forced JSON mode first
    try:
        llm = get_llm(model=model, force_json=True)
        full_prompt = f"[INST] {SYSTEM_PROMPT}\n\n{prompt} [/INST]"
        response = llm.invoke(full_prompt)
        parsed = json.loads(response.strip())
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    # Fallback: invoke without JSON forcing, extract manually
    response = llm_invoke(prompt, model=model)
    return extract_json(response)


def extract_json(text: str) -> dict[str, Any]:
    """
    Extract JSON from LLM response text.
    Handles:
      - Raw JSON
      - JSON wrapped in ```json ... ```
      - JSON embedded in prose
    """
    # Try direct parse first
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Try extracting from markdown code block
    match = re.search(r"```(?:json)?\s*\n?(.*?)\n?```", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1).strip())
        except json.JSONDecodeError:
            pass

    # Try finding first { ... } block
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(0))
        except json.JSONDecodeError:
            pass

    # Give up, return raw text wrapped
    return {"raw_response": text, "parse_error": True}
