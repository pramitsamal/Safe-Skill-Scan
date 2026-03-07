"""Recursive base64 extraction and decoding for obfuscation detection."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

# Match base64-encoded strings (minimum 20 chars to avoid false positives)
BASE64_RE = re.compile(
    r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})"
)

# Common base64 wrappers in code
BASE64_CALL_RE = re.compile(
    r"(?:base64\.b64decode|atob|Base64\.decode|b64decode)\s*\(\s*['\"]"
    r"([A-Za-z0-9+/=]+)['\"]",
    re.IGNORECASE,
)

MAX_DECODE_DEPTH = 3
MAX_DECODE_LENGTH = 100_000


@dataclass
class DecodedPayload:
    """A decoded base64 payload."""

    encoded: str
    decoded: str
    depth: int  # 1 = single decode, 2 = double-encoded, etc.
    line_number: int = 0
    context: str = ""  # surrounding text


def extract_and_decode(
    text: str, max_depth: int = MAX_DECODE_DEPTH
) -> list[DecodedPayload]:
    """Find and recursively decode base64 strings in text.

    Returns all successfully decoded payloads.
    """
    results: list[DecodedPayload] = []
    seen: set[str] = set()

    # Find explicit base64 calls
    for match in BASE64_CALL_RE.finditer(text):
        encoded = match.group(1)
        if encoded in seen:
            continue
        seen.add(encoded)
        decoded_chain = _recursive_decode(encoded, max_depth)
        if decoded_chain:
            results.append(
                DecodedPayload(
                    encoded=encoded,
                    decoded=decoded_chain[-1],
                    depth=len(decoded_chain),
                    context=text[max(0, match.start() - 30) : match.end() + 30],
                )
            )

    # Find standalone base64 strings
    for match in BASE64_RE.finditer(text):
        encoded = match.group(0)
        if encoded in seen:
            continue
        seen.add(encoded)

        decoded_chain = _recursive_decode(encoded, max_depth)
        if decoded_chain:
            results.append(
                DecodedPayload(
                    encoded=encoded,
                    decoded=decoded_chain[-1],
                    depth=len(decoded_chain),
                    context=text[max(0, match.start() - 30) : match.end() + 30],
                )
            )

    return results


def _recursive_decode(
    encoded: str, max_depth: int, depth: int = 0
) -> list[str]:
    """Recursively decode base64, returning the chain of decoded strings."""
    if depth >= max_depth or len(encoded) > MAX_DECODE_LENGTH:
        return []

    try:
        decoded_bytes = base64.b64decode(encoded, validate=True)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
    except Exception:
        return []

    # Check if it's meaningful text (not random binary)
    if not _is_text_content(decoded):
        return []

    chain = [decoded]

    # Check if the decoded content is itself base64
    inner_matches = BASE64_RE.findall(decoded)
    for inner in inner_matches:
        if len(inner) >= 20:
            deeper = _recursive_decode(inner, max_depth, depth + 1)
            if deeper:
                chain.extend(deeper)
                break

    return chain


def _is_text_content(s: str) -> bool:
    """Check if a string looks like meaningful text content."""
    if not s or len(s) < 4:
        return False
    # Count printable ASCII ratio
    printable = sum(1 for c in s if 32 <= ord(c) <= 126 or c in "\n\r\t")
    return printable / len(s) > 0.7
