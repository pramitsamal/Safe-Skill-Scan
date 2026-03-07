"""ScanStore: read/write scan results to SQLite."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..models import (
    Finding,
    LLMVerdict,
    ScanResult,
    ScanRun,
    SkillInput,
    Verdict,
)
from .schema import init_scan_db


class ScanStore:
    """Manages all scan-related database operations."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.conn = init_scan_db(self.db_path)

    def close(self) -> None:
        self.conn.close()

    # --- Scan Runs ---

    def create_run(self, run: ScanRun) -> None:
        self.conn.execute(
            """INSERT INTO scan_runs (run_id, started_at, config_json, total_skills)
               VALUES (?, ?, ?, ?)""",
            (run.run_id, run.started_at, run.config_json, run.total_skills),
        )
        self.conn.commit()

    def complete_run(
        self, run_id: str, passed: int, rejected: int, review: int
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            """UPDATE scan_runs
               SET completed_at=?, skills_passed=?, skills_rejected=?, skills_review=?
               WHERE run_id=?""",
            (now, passed, rejected, review, run_id),
        )
        self.conn.commit()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        cur = self.conn.execute(
            "SELECT * FROM scan_runs WHERE run_id=?", (run_id,)
        )
        row = cur.fetchone()
        if not row:
            return None
        cols = [d[0] for d in cur.description]
        return dict(zip(cols, row))

    def get_latest_run(self) -> dict[str, Any] | None:
        cur = self.conn.execute(
            "SELECT * FROM scan_runs ORDER BY started_at DESC LIMIT 1"
        )
        row = cur.fetchone()
        if not row:
            return None
        cols = [d[0] for d in cur.description]
        return dict(zip(cols, row))

    # --- Scan Results ---

    def upsert_result(self, result: ScanResult) -> None:
        self.conn.execute(
            """INSERT OR REPLACE INTO scan_results
               (slug, run_id, final_verdict, final_stage, overall_risk_score,
                started_at, completed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                result.slug,
                result.run_id,
                result.final_verdict.value,
                result.final_stage,
                result.overall_risk_score,
                result.started_at,
                result.completed_at,
            ),
        )
        self.conn.commit()

    def batch_upsert_results(self, results: list[ScanResult]) -> None:
        self.conn.executemany(
            """INSERT OR REPLACE INTO scan_results
               (slug, run_id, final_verdict, final_stage, overall_risk_score,
                started_at, completed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    r.slug, r.run_id, r.final_verdict.value, r.final_stage,
                    r.overall_risk_score, r.started_at, r.completed_at,
                )
                for r in results
            ],
        )
        self.conn.commit()

    def get_results_by_verdict(
        self, run_id: str, verdict: Verdict
    ) -> list[dict[str, Any]]:
        cur = self.conn.execute(
            """SELECT * FROM scan_results
               WHERE run_id=? AND final_verdict=?
               ORDER BY overall_risk_score DESC""",
            (run_id, verdict.value),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_results_by_stage(
        self, run_id: str, stage: int
    ) -> list[dict[str, Any]]:
        """Get skills whose final decision was made at a given stage."""
        cur = self.conn.execute(
            """SELECT * FROM scan_results
               WHERE run_id=? AND final_stage=?""",
            (run_id, stage),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_pending_slugs(self, run_id: str) -> list[str]:
        """Get slugs still pending (for resume)."""
        cur = self.conn.execute(
            """SELECT slug FROM scan_results
               WHERE run_id=? AND final_verdict='PENDING'""",
            (run_id,),
        )
        return [row[0] for row in cur.fetchall()]

    def get_result(self, slug: str, run_id: str) -> dict[str, Any] | None:
        cur = self.conn.execute(
            "SELECT * FROM scan_results WHERE slug=? AND run_id=?",
            (slug, run_id),
        )
        row = cur.fetchone()
        if not row:
            return None
        cols = [d[0] for d in cur.description]
        return dict(zip(cols, row))

    # --- Findings ---

    def add_finding(self, finding: Finding) -> None:
        self.conn.execute(
            """INSERT INTO scan_findings
               (slug, run_id, stage, rule_id, severity, category,
                description, evidence_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding.slug,
                finding.run_id,
                finding.stage,
                finding.rule_id,
                finding.severity.value,
                finding.category,
                finding.description,
                json.dumps(finding.evidence),
                finding.created_at,
            ),
        )
        self.conn.commit()

    def batch_add_findings(self, findings: list[Finding]) -> None:
        if not findings:
            return
        self.conn.executemany(
            """INSERT INTO scan_findings
               (slug, run_id, stage, rule_id, severity, category,
                description, evidence_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    f.slug, f.run_id, f.stage, f.rule_id, f.severity.value,
                    f.category, f.description, json.dumps(f.evidence, default=lambda x: float(x) if hasattr(x, 'item') else str(x)),
                    f.created_at,
                )
                for f in findings
            ],
        )
        self.conn.commit()

    def get_findings(
        self,
        run_id: str,
        slug: str | None = None,
        stage: int | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM scan_findings WHERE run_id=?"
        params: list[Any] = [run_id]
        if slug:
            query += " AND slug=?"
            params.append(slug)
        if stage is not None:
            query += " AND stage=?"
            params.append(stage)
        if severity:
            query += " AND severity=?"
            params.append(severity)
        query += " ORDER BY id"
        cur = self.conn.execute(query, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    # --- LLM Verdicts ---

    def add_llm_verdict(self, v: LLMVerdict) -> None:
        self.conn.execute(
            """INSERT OR REPLACE INTO llm_verdicts
               (slug, run_id, model_name, question_id, verdict,
                risk_score, reasoning, tokens_used, cost_usd)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                v.slug, v.run_id, v.model_name, v.question_id,
                v.verdict, v.risk_score, v.reasoning,
                v.tokens_used, v.cost_usd,
            ),
        )
        self.conn.commit()

    def batch_add_llm_verdicts(self, verdicts: list[LLMVerdict]) -> None:
        if not verdicts:
            return
        self.conn.executemany(
            """INSERT OR REPLACE INTO llm_verdicts
               (slug, run_id, model_name, question_id, verdict,
                risk_score, reasoning, tokens_used, cost_usd)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    v.slug, v.run_id, v.model_name, v.question_id,
                    v.verdict, v.risk_score, v.reasoning,
                    v.tokens_used, v.cost_usd,
                )
                for v in verdicts
            ],
        )
        self.conn.commit()

    # --- Embedding Cache ---

    def get_cached_embedding(
        self, content_sha256: str, segment_index: int, model_name: str
    ) -> bytes | None:
        cur = self.conn.execute(
            """SELECT embedding FROM embedding_cache
               WHERE content_sha256=? AND segment_index=? AND model_name=?""",
            (content_sha256, segment_index, model_name),
        )
        row = cur.fetchone()
        return row[0] if row else None

    def cache_embedding(
        self,
        content_sha256: str,
        segment_index: int,
        embedding: bytes,
        model_name: str,
    ) -> None:
        self.conn.execute(
            """INSERT OR REPLACE INTO embedding_cache
               (content_sha256, segment_index, embedding, model_name)
               VALUES (?, ?, ?, ?)""",
            (content_sha256, segment_index, embedding, model_name),
        )
        self.conn.commit()

    def batch_cache_embeddings(
        self,
        entries: list[tuple[str, int, bytes, str]],
    ) -> None:
        """Batch insert embeddings. Each entry: (sha256, index, blob, model)."""
        if not entries:
            return
        self.conn.executemany(
            """INSERT OR REPLACE INTO embedding_cache
               (content_sha256, segment_index, embedding, model_name)
               VALUES (?, ?, ?, ?)""",
            entries,
        )
        self.conn.commit()

    # --- Input loading ---

    def load_skills_from_source_db(
        self, source_db_path: str | Path
    ) -> list[SkillInput]:
        """Load skills from the scraper's skills.db."""
        source = sqlite3.connect(str(source_db_path))
        cur = source.execute(
            """SELECT s.slug, c.skill_md, s.content_sha256,
                      s.is_suspicious, s.has_dangerous_unicode
               FROM skills s
               JOIN skill_content c ON s.slug = c.slug
               WHERE c.skill_md IS NOT NULL AND c.skill_md != ''"""
        )
        results = []
        for row in cur.fetchall():
            results.append(
                SkillInput(
                    slug=row[0],
                    content=row[1],
                    content_sha256=row[2] or "",
                    is_suspicious=bool(row[3]),
                    has_dangerous_unicode=bool(row[4]),
                )
            )
        source.close()
        return results

    def load_skills_from_jsonl(self, jsonl_path: str | Path) -> list[SkillInput]:
        """Load skills from JSONL file."""
        import json as _json

        results = []
        with open(jsonl_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                data = _json.loads(line)
                content = data.get("skill_md", "")
                if not content:
                    continue
                results.append(
                    SkillInput(
                        slug=data.get("slug", ""),
                        content=content,
                        content_sha256=data.get("content_sha256", ""),
                        is_suspicious=data.get("is_suspicious", False)
                        or data.get("isSuspicious", False),
                        has_dangerous_unicode=data.get(
                            "has_dangerous_unicode", False
                        ),
                    )
                )
        return results

    def load_skills_from_directory(
        self, files_dir: str | Path
    ) -> list[SkillInput]:
        """Load skills from data/files/{slug}/SKILL.md."""
        from ..utils.markdown_parser import compute_sha256

        files_dir = Path(files_dir)
        results = []
        for skill_dir in sorted(files_dir.iterdir()):
            md_path = skill_dir / "SKILL.md"
            if not md_path.exists():
                continue
            content = md_path.read_text(encoding="utf-8", errors="replace")
            results.append(
                SkillInput(
                    slug=skill_dir.name,
                    content=content,
                    content_sha256=compute_sha256(content),
                )
            )
        return results

    # --- Stats ---

    def get_summary(self, run_id: str) -> dict[str, int]:
        """Get summary counts for a run."""
        counts: dict[str, int] = {}
        for verdict in ["PASS", "REJECT", "HUMAN_REVIEW", "PENDING", "ESCALATE"]:
            cur = self.conn.execute(
                "SELECT COUNT(*) FROM scan_results WHERE run_id=? AND final_verdict=?",
                (run_id, verdict),
            )
            counts[verdict] = cur.fetchone()[0]
        cur = self.conn.execute(
            "SELECT COUNT(*) FROM scan_findings WHERE run_id=?", (run_id,)
        )
        counts["total_findings"] = cur.fetchone()[0]
        return counts
