"""Scanner configuration: thresholds, API keys, paths."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(env_path: Path | None = None) -> None:
    """Load .env file into os.environ. Minimal implementation, no dependencies."""
    if env_path is None:
        env_path = Path(__file__).parent.parent / ".env"
    if not env_path.exists():
        return
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip("'\"")
            if key and value:
                os.environ.setdefault(key, value)


@dataclass
class ScannerConfig:
    """Central configuration for the security scanner pipeline."""

    # --- Paths ---
    data_dir: Path = field(default_factory=lambda: Path("data"))
    results_dir: Path = field(default_factory=lambda: Path("scan_results"))
    rules_dir: Path = field(default_factory=lambda: Path(__file__).parent / "rules")
    db_path: Path | None = None  # auto-resolved from data_dir

    # --- Input mode (auto-detected) ---
    # Supports: sqlite (skills.db), directory (data/files/), jsonl (skills.jsonl)
    input_mode: str = "auto"

    # --- Stage 0 thresholds ---
    max_content_size: int = 500 * 1024  # 500 KB
    dedup_enabled: bool = True

    # --- Stage 1 thresholds ---
    stage1_workers: int = 8
    ast_parse_timeout: int = 5  # seconds
    suspicious_prior_boost: float = 0.15  # bonus risk for is_suspicious=1

    # --- Stage 2 thresholds ---
    stage2_workers: int = 4
    embedding_model: str = "all-MiniLM-L6-v2"
    semantic_drift_threshold: float = 0.45
    neighbor_window: int = 3
    # Aggregation weights
    weight_structural_entropy: float = 0.55
    weight_semantic_coherence: float = 0.35
    weight_url_density: float = 0.05
    weight_description_consistency: float = 0.05
    # Score thresholds
    stage2_reject_threshold: float = 0.80
    stage2_escalate_threshold: float = 0.50

    # --- Stage 3 thresholds ---
    stage3_human_review_threshold: float = 0.90
    stage3_reject_threshold: float = 0.60
    stage3_clarification_threshold: float = 0.40
    # LLM API keys (from env)
    anthropic_api_key: str = ""
    openai_api_key: str = ""
    google_api_key: str = ""
    # Model names
    claude_model: str = "claude-sonnet-4-6"
    gpt_model: str = "gpt-5-mini"
    gemini_model: str = "gemini-2.0-flash"
    # Phase-specific models
    light_scan_model: str = "claude-haiku-4-5-20251001"
    full_audit_model: str = "claude-sonnet-4-6"
    stage3_max_concurrent: int = 5

    # --- Stage 4 ---
    sandbox_export_dir: Path = field(
        default_factory=lambda: Path("scan_results/sandbox_export")
    )

    # --- General ---
    batch_size: int = 200
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.results_dir = Path(self.results_dir)
        if self.db_path is None:
            self.db_path = self.data_dir / "skills.db"
        else:
            self.db_path = Path(self.db_path)
        self.sandbox_export_dir = Path(self.sandbox_export_dir)

        # Load .env file first, then read from environment
        _load_dotenv()
        if not self.anthropic_api_key:
            self.anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not self.openai_api_key:
            self.openai_api_key = os.environ.get("OPENAI_API_KEY", "")
        if not self.google_api_key:
            self.google_api_key = os.environ.get("GOOGLE_API_KEY", "")

        # Security: clear keys from environ after loading to prevent
        # child processes or skill code from reading them
        for key_name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY"):
            if key_name in os.environ:
                del os.environ[key_name]

    @property
    def jsonl_path(self) -> Path:
        return self.data_dir / "skills.jsonl"

    @property
    def files_dir(self) -> Path:
        return self.data_dir / "files"

    @property
    def scan_db_path(self) -> Path:
        return self.results_dir / "scan.db"

    def detect_input_mode(self) -> str:
        """Auto-detect available input source."""
        if self.input_mode != "auto":
            return self.input_mode
        if self.db_path and self.db_path.exists():
            return "sqlite"
        if self.files_dir.exists() and any(self.files_dir.iterdir()):
            return "directory"
        if self.jsonl_path.exists():
            return "jsonl"
        raise FileNotFoundError(
            f"No input data found. Expected skills.db, data/files/, or skills.jsonl "
            f"in {self.data_dir}"
        )

    @classmethod
    def from_file(cls, path: str | Path) -> ScannerConfig:
        """Load config from JSON file."""
        with open(path) as f:
            data = json.load(f)
        return cls(**data)
