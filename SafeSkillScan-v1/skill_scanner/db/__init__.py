"""Database layer for scan results."""

from .schema import init_scan_db
from .store import ScanStore

__all__ = ["init_scan_db", "ScanStore"]
