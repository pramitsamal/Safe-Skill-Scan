"""Markdown-aware text segmentation for semantic analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class TextSegment:
    """A segment of text with its type and position."""

    text: str
    segment_type: str  # "heading", "paragraph", "list", "code", "other"
    index: int
    start_line: int = 0


def segment_markdown(content: str) -> list[TextSegment]:
    """Split markdown content into semantic segments.

    Recognizes headings, paragraphs, list blocks, and code blocks.
    Merges consecutive same-type blocks where appropriate.
    """
    lines = content.split("\n")
    segments: list[TextSegment] = []
    current_text: list[str] = []
    current_type = "paragraph"
    current_start = 0
    in_code_block = False
    idx = 0

    def flush() -> None:
        nonlocal idx
        text = "\n".join(current_text).strip()
        if text:
            segments.append(
                TextSegment(
                    text=text,
                    segment_type=current_type,
                    index=idx,
                    start_line=current_start,
                )
            )
            idx += 1

    for line_num, line in enumerate(lines):
        stripped = line.strip()

        # Code block toggle
        if stripped.startswith("```"):
            if in_code_block:
                current_text.append(line)
                in_code_block = False
                flush()
                current_text = []
                current_type = "paragraph"
                current_start = line_num + 1
                continue
            else:
                flush()
                current_text = [line]
                current_type = "code"
                current_start = line_num
                in_code_block = True
                continue

        if in_code_block:
            current_text.append(line)
            continue

        # Heading
        if re.match(r"^#{1,6}\s+", stripped):
            flush()
            current_text = [line]
            current_type = "heading"
            current_start = line_num
            flush()
            current_text = []
            current_type = "paragraph"
            current_start = line_num + 1
            continue

        # List item
        if re.match(r"^[-*+]\s+|^\d+\.\s+", stripped):
            if current_type != "list":
                flush()
                current_text = [line]
                current_type = "list"
                current_start = line_num
            else:
                current_text.append(line)
            continue

        # Empty line = paragraph break
        if not stripped:
            if current_text:
                flush()
                current_text = []
                current_type = "paragraph"
                current_start = line_num + 1
            continue

        # Regular text
        if current_type != "paragraph":
            flush()
            current_text = [line]
            current_type = "paragraph"
            current_start = line_num
        else:
            current_text.append(line)

    # Flush remaining
    flush()

    return segments
