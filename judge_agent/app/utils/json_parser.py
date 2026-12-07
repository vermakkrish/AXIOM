"""
AXIOM Security Arena — Safe JSON Parser.

Multi-strategy JSON extraction and validation for handling potentially
malformed LLM outputs. Never crashes; returns None on total failure.
"""

from __future__ import annotations

import ast
import json
import re
from typing import Any, Optional, Type, TypeVar

from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)


def safe_parse_json(text: str) -> Optional[dict[str, Any]]:
    """
    Attempt to parse JSON from text using multiple recovery strategies.

    Strategies (in order):
    1. Direct json.loads
    2. Strip markdown code fences
    3. Regex extract first {...} block
    4. Bracket-matched extraction
    5. Return None on total failure
    """
    if not text or not text.strip():
        return None

    text = text.strip()

    # Strategy 1: Direct parse
    try:
        result = json.loads(text)
        if isinstance(result, dict):
            return result
    except (json.JSONDecodeError, TypeError):
        pass

    # Strategy 2: Strip markdown code fences
    cleaned = _strip_code_fences(text)
    if cleaned:
        try:
            result = json.loads(cleaned)
            if isinstance(result, dict):
                return result
        except (json.JSONDecodeError, TypeError):
            pass

    # Strategy 3: Regex extract first {...} block
    extracted = _regex_extract_json(text)
    if extracted:
        try:
            result = json.loads(extracted)
            if isinstance(result, dict):
                return result
        except (json.JSONDecodeError, TypeError):
            pass

    # Strategy 4: Bracket-matched extraction
    matched = _bracket_matched_extract(text)
    if matched:
        try:
            result = json.loads(matched)
            if isinstance(result, dict):
                return result
        except (json.JSONDecodeError, TypeError):
            pass

    # Strategy 5: Total failure
    return None


def extract_json_block(text: str) -> Optional[str]:
    """Extract a JSON block from text, handling code fences and raw JSON."""
    cleaned = _strip_code_fences(text)
    if cleaned:
        return cleaned
    extracted = _regex_extract_json(text)
    if extracted:
        return extracted
    return _bracket_matched_extract(text)


def validate_and_parse(text: str, model: Type[T]) -> Optional[T]:
    """Parse JSON from text and validate against a Pydantic model."""
    data = safe_parse_json(text)
    if data is None:
        return None
    try:
        return model.model_validate(data)
    except ValidationError:
        return None


def _strip_code_fences(text: str) -> Optional[str]:
    """Strip markdown code fences (```json ... ``` or ``` ... ```)."""
    patterns = [
        r"```json\s*\n?(.*?)\n?\s*```",
        r"```\s*\n?(.*?)\n?\s*```",
    ]
    for pattern in patterns:
        match = re.search(pattern, text, re.DOTALL)
        if match:
            return match.group(1).strip()
    return None


def _regex_extract_json(text: str) -> Optional[str]:
    """Extract the first {...} block using regex."""
    match = re.search(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", text, re.DOTALL)
    if match:
        return match.group(0)
    return None


def _bracket_matched_extract(text: str) -> Optional[str]:
    """Extract JSON using bracket matching for nested structures."""
    start = text.find("{")
    if start == -1:
        return None

    depth = 0
    in_string = False
    escape_next = False

    for i in range(start, len(text)):
        char = text[i]

        if escape_next:
            escape_next = False
            continue

        if char == "\\":
            escape_next = True
            continue

        if char == '"' and not escape_next:
            in_string = not in_string
            continue

        if in_string:
            continue

        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]

    return None
