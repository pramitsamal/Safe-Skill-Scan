"""Stage 4: Export candidates for physical isolation sandbox.

Identifies skills that need dynamic testing and packages them
for transfer to a physically isolated machine.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from ..config import ScannerConfig
from ..models import SkillInput, StageVerdict, Verdict

logger = logging.getLogger(__name__)


def select_stage4_candidates(
    skills: list[SkillInput],
    stage_verdicts: dict[str, dict[int, StageVerdict]],
) -> list[SkillInput]:
    """Select skills that need dynamic sandbox testing.

    Criteria:
    - Contains executable code blocks (python/bash)
    - Stage 1 detected subprocess/exec/network calls
    - Not already REJECT'ed by Stage 3
    """
    from ..utils.markdown_parser import extract_code_blocks

    candidates = []
    for skill in skills:
        verdicts = stage_verdicts.get(skill.slug, {})

        # Skip if already conclusively rejected or passed
        final_verdict = None
        for stage in sorted(verdicts.keys(), reverse=True):
            v = verdicts[stage]
            if v.verdict in (Verdict.REJECT, Verdict.PASS):
                final_verdict = v.verdict
                break

        if final_verdict == Verdict.REJECT:
            continue
        if final_verdict == Verdict.PASS:
            continue

        # Check for executable code
        code_blocks = extract_code_blocks(skill.content)
        has_executable = any(
            lang in ("python", "py", "python3", "bash", "sh", "shell", "zsh")
            for lang, _code in code_blocks
        )
        if not has_executable:
            continue

        # Check for dangerous calls in Stage 1 findings
        stage1 = verdicts.get(1)
        if stage1:
            has_dangerous_calls = any(
                f.rule_id.startswith(("AST-CALL", "EXE-", "BASH-"))
                for f in stage1.findings
            )
            if has_dangerous_calls:
                candidates.append(skill)
                continue

        # Also include HUMAN_REVIEW with code
        if any(v.verdict == Verdict.HUMAN_REVIEW for v in verdicts.values()):
            candidates.append(skill)

    logger.info("Stage 4: %d candidates selected for sandbox testing", len(candidates))
    return candidates


def export_candidates(
    candidates: list[SkillInput],
    stage_verdicts: dict[str, dict[int, StageVerdict]],
    output_dir: str | Path,
    run_id: str,
) -> Path:
    """Export candidates as a self-contained sandbox package.

    Returns the path to the export directory.
    """
    output_dir = Path(output_dir)
    skills_dir = output_dir / "skills"
    runner_dir = output_dir / "runner"

    skills_dir.mkdir(parents=True, exist_ok=True)
    runner_dir.mkdir(parents=True, exist_ok=True)

    # Write manifest
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "total_candidates": len(candidates),
        "skills": [],
    }

    for skill in candidates:
        slug = skill.slug
        slug_dir = skills_dir / slug
        slug_dir.mkdir(exist_ok=True)

        # Write SKILL.md
        (slug_dir / "SKILL.md").write_text(skill.content, encoding="utf-8")

        # Write metadata
        verdicts = stage_verdicts.get(slug, {})
        metadata: dict[str, Any] = {
            "slug": slug,
            "is_suspicious": skill.is_suspicious,
            "has_dangerous_unicode": skill.has_dangerous_unicode,
            "findings_summary": {},
        }
        for stage, v in sorted(verdicts.items()):
            metadata["findings_summary"][f"stage{stage}"] = {
                "verdict": v.verdict.value,
                "risk_score": v.risk_score,
                "finding_count": len(v.findings),
            }

        (slug_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2), encoding="utf-8"
        )
        manifest["skills"].append({
            "slug": slug,
            "risk_score": max(
                (v.risk_score for v in verdicts.values()), default=0.0
            ),
        })

    # Write manifest
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )

    # Copy runner files
    _write_runner_files(runner_dir)

    # Write README
    _write_sandbox_readme(output_dir)

    logger.info("Stage 4 export complete: %d skills → %s", len(candidates), output_dir)
    return output_dir


def _write_runner_files(runner_dir: Path) -> None:
    """Write the sandbox runner scripts."""
    # Main runner
    (runner_dir / "run_sandbox.py").write_text(
        '"""Sandbox runner for physically isolated skill testing.\n\n'
        "Run this on the isolated machine after deploying the package.\n"
        'Usage: python run_sandbox.py --skills-dir ../skills --output ../results\n"""\n\n'
        "import argparse\nimport json\nimport os\nimport subprocess\nimport sys\n"
        "from pathlib import Path\nfrom datetime import datetime, timezone\n\n\n"
        "def main():\n"
        "    parser = argparse.ArgumentParser(description='Sandbox skill tester')\n"
        "    parser.add_argument('--skills-dir', default='../skills')\n"
        "    parser.add_argument('--output', default='../results')\n"
        "    parser.add_argument('--timeout', type=int, default=30)\n"
        "    args = parser.parse_args()\n\n"
        "    skills_dir = Path(args.skills_dir)\n"
        "    output_dir = Path(args.output)\n"
        "    output_dir.mkdir(parents=True, exist_ok=True)\n\n"
        "    for skill_dir in sorted(skills_dir.iterdir()):\n"
        "        if not skill_dir.is_dir():\n"
        "            continue\n"
        "        slug = skill_dir.name\n"
        "        print(f'Testing: {slug}')\n"
        "        result = test_skill(skill_dir, args.timeout)\n"
        "        (output_dir / f'{slug}.json').write_text(\n"
        "            json.dumps(result, indent=2))\n\n"
        "    print(f'Results written to {output_dir}')\n\n\n"
        "def test_skill(skill_dir, timeout):\n"
        "    result = {\n"
        "        'slug': skill_dir.name,\n"
        "        'tested_at': datetime.now(timezone.utc).isoformat(),\n"
        "        'network_attempts': [],\n"
        "        'file_changes': [],\n"
        "        'processes_spawned': [],\n"
        "        'errors': [],\n"
        "    }\n"
        "    # Monitor and test logic goes here\n"
        "    # This is a scaffold — implement per your isolation setup\n"
        "    return result\n\n\n"
        "if __name__ == '__main__':\n"
        "    main()\n",
        encoding="utf-8",
    )

    # Requirements
    (runner_dir / "requirements.txt").write_text(
        "# Sandbox runner dependencies\n"
        "# Install in isolated environment\n",
        encoding="utf-8",
    )


def _write_sandbox_readme(output_dir: Path) -> None:
    """Write deployment guide for the physical machine."""
    (output_dir / "README_SANDBOX.md").write_text(
        "# Sandbox Deployment Guide\n\n"
        "## Prerequisites\n"
        "- Physically isolated machine (no internet access)\n"
        "- Python 3.10+\n"
        "- Docker or bubblewrap (recommended)\n\n"
        "## Setup\n"
        "1. Transfer this directory to the isolated machine (USB/SCP)\n"
        "2. `cd runner && pip install -r requirements.txt`\n\n"
        "## Running\n"
        "```bash\n"
        "cd runner\n"
        "python run_sandbox.py --skills-dir ../skills --output ../results\n"
        "```\n\n"
        "## Security Notes\n"
        "- Disconnect network before testing\n"
        "- Use a disposable VM or container\n"
        "- Monitor: file system, network, processes\n"
        "- Plant honeypot credentials in environment\n\n"
        "## Results\n"
        "Transfer `results/` directory back to the analysis machine.\n"
        "Import with: `python -m skill_scanner import-sandbox --input ./results`\n",
        encoding="utf-8",
    )
