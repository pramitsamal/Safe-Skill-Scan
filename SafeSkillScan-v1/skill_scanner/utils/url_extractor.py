"""URL, IP, and domain extraction from text."""

from __future__ import annotations

import re
from dataclasses import dataclass

try:
    import tldextract
    HAS_TLDEXTRACT = True
except ImportError:
    HAS_TLDEXTRACT = False

# URL pattern (simplified but effective)
URL_RE = re.compile(
    r"https?://[^\s\"\'\)\]\}>`,;]+",
    re.IGNORECASE,
)

# IP address pattern
IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

# Domain-like pattern (for non-URL references)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
    re.IGNORECASE,
)


@dataclass
class ExtractedURL:
    """An extracted URL with metadata."""

    url: str
    domain: str
    registered_domain: str
    is_ip: bool = False
    line_number: int = 0


def extract_urls(text: str) -> list[ExtractedURL]:
    """Extract all URLs from text with domain analysis."""
    results = []
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".")
        domain = _extract_domain(url)
        reg_domain = _registered_domain(url)
        results.append(
            ExtractedURL(
                url=url,
                domain=domain,
                registered_domain=reg_domain,
            )
        )
    return results


def extract_domains(text: str) -> list[str]:
    """Extract all domain-like strings from text (not just URLs)."""
    domains = set()
    for match in DOMAIN_RE.finditer(text):
        d = match.group(0).lower()
        # Filter common false positives
        if d.endswith((".md", ".py", ".js", ".ts", ".json", ".yaml", ".yml")):
            continue
        domains.add(d)
    return sorted(domains)


def extract_ips(text: str) -> list[str]:
    """Extract all IP addresses from text."""
    ips = set()
    for match in IP_RE.finditer(text):
        ip = match.group(0)
        # Basic validation
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            ips.add(ip)
    return sorted(ips)


def _extract_domain(url: str) -> str:
    """Get the hostname from a URL."""
    # Remove protocol
    if "://" in url:
        url = url.split("://", 1)[1]
    # Remove path
    host = url.split("/", 1)[0]
    # Remove port
    host = host.split(":")[0]
    return host.lower()


def _registered_domain(url: str) -> str:
    """Get the registered domain (e.g., example.com from sub.example.com)."""
    if HAS_TLDEXTRACT:
        ext = tldextract.extract(url)
        if ext.registered_domain:
            return ext.registered_domain
    # Fallback: simple extraction
    host = _extract_domain(url)
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host
