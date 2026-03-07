"""YAML frontmatter + heading structure parser for SKILL.md files."""

from __future__ import annotations

import hashlib
import re
from typing import Any

import yaml


def compute_sha256(content: str) -> str:
    """Compute SHA-256 hash of content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


_FRONTMATTER_RE = re.compile(
    r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL
)


def parse_frontmatter(content: str) -> tuple[dict[str, Any], str]:
    """Extract YAML frontmatter from markdown content.

    Returns (frontmatter_dict, body_without_frontmatter).
    If no frontmatter found, returns ({}, original_content).
    """
    match = _FRONTMATTER_RE.match(content)
    if not match:
        return {}, content

    yaml_text = match.group(1)
    body = content[match.end():]

    try:
        data = yaml.safe_load(yaml_text)
        if not isinstance(data, dict):
            return {}, content
        return data, body
    except yaml.YAMLError:
        return {}, content


_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+)$", re.MULTILINE)


def extract_headings(content: str) -> list[tuple[int, str]]:
    """Extract all markdown headings as (level, text) tuples."""
    return [
        (len(m.group(1)), m.group(2).strip())
        for m in _HEADING_RE.finditer(content)
    ]


_CODE_BLOCK_RE = re.compile(
    r"```(\w*)\n(.*?)```", re.DOTALL
)


def extract_code_blocks(content: str) -> list[tuple[str, str]]:
    """Extract fenced code blocks as (language, code) tuples."""
    return [
        (m.group(1).lower(), m.group(2))
        for m in _CODE_BLOCK_RE.finditer(content)
    ]
