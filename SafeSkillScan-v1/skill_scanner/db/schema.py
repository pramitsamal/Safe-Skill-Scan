"""Database schema for scan results."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCAN_TABLES_SQL = """
-- Scan run records
CREATE TABLE IF NOT EXISTS scan_runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    config_json TEXT NOT NULL DEFAULT '{}',
    total_skills INTEGER DEFAULT 0,
    skills_passed INTEGER DEFAULT 0,
    skills_rejected INTEGER DEFAULT 0,
    skills_review INTEGER DEFAULT 0
);

-- Per-skill scan results
CREATE TABLE IF NOT EXISTS scan_results (
    slug TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id),
    final_verdict TEXT NOT NULL DEFAULT 'PENDING',
    final_stage INTEGER NOT NULL DEFAULT 0,
    overall_risk_score REAL DEFAULT 0.0,
    started_at TEXT,
    completed_at TEXT,
    PRIMARY KEY (slug, run_id)
);

-- Findings from all stages
CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL,
    run_id TEXT NOT NULL,
    stage INTEGER NOT NULL,
    rule_id TEXT DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'INFO',
    category TEXT DEFAULT '',
    description TEXT NOT NULL,
    evidence_json TEXT DEFAULT '{}',
    created_at TEXT NOT NULL
);

-- Stage 2 embedding cache
CREATE TABLE IF NOT EXISTS embedding_cache (
    content_sha256 TEXT NOT NULL,
    segment_index INTEGER NOT NULL,
    embedding BLOB NOT NULL,
    model_name TEXT NOT NULL DEFAULT 'all-MiniLM-L6-v2',
    PRIMARY KEY (content_sha256, segment_index, model_name)
);

-- Stage 3 LLM verdicts
CREATE TABLE IF NOT EXISTS llm_verdicts (
    slug TEXT NOT NULL,
    run_id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    question_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score REAL DEFAULT 0.0,
    reasoning TEXT DEFAULT '',
    tokens_used INTEGER DEFAULT 0,
    cost_usd REAL DEFAULT 0.0,
    PRIMARY KEY (slug, run_id, model_name, question_id)
);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_scan_results_verdict
    ON scan_results(final_verdict);
CREATE INDEX IF NOT EXISTS idx_scan_results_run
    ON scan_results(run_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_slug
    ON scan_findings(slug, run_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_severity
    ON scan_findings(severity);
CREATE INDEX IF NOT EXISTS idx_scan_findings_stage
    ON scan_findings(stage);
"""


def init_scan_db(db_path: str | Path) -> sqlite3.Connection:
    """Initialize the scan database with all required tables.

    Uses WAL mode for concurrent reads. Creates the DB file if needed.
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCAN_TABLES_SQL)
    # Migrations: add columns if missing
    _migrate(conn)
    conn.commit()
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Add new columns to existing tables (idempotent)."""
    cur = conn.execute("PRAGMA table_info(scan_results)")
    existing_cols = {row[1] for row in cur.fetchall()}
    if "pre_s3_verdict" not in existing_cols:
        conn.execute("ALTER TABLE scan_results ADD COLUMN pre_s3_verdict TEXT")
    if "pre_s3_stage" not in existing_cols:
        conn.execute("ALTER TABLE scan_results ADD COLUMN pre_s3_stage INTEGER")
