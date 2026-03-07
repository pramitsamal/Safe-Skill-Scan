"""Build self-contained sandbox packages for isolated testing."""

from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path
from typing import Any

from ..models import SkillInput, StageVerdict
from ..stages.stage4_export import export_candidates, select_stage4_candidates

logger = logging.getLogger(__name__)


def build_sandbox_package(
    skills: list[SkillInput],
    stage_verdicts: dict[str, dict[int, StageVerdict]],
    output_dir: str | Path,
    run_id: str,
) -> Path:
    """Build a complete sandbox package.

    1. Select candidates based on stage verdicts
    2. Export skills + metadata + runner
    3. Return path to package
    """
    candidates = select_stage4_candidates(skills, stage_verdicts)

    if not candidates:
        logger.info("No candidates for Stage 4 sandbox testing")
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "manifest.json").write_text(
            json.dumps({"run_id": run_id, "total_candidates": 0, "skills": []}),
            encoding="utf-8",
        )
        return output_dir

    return export_candidates(candidates, stage_verdicts, output_dir, run_id)
