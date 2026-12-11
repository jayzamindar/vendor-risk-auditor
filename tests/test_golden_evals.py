"""Phase 7.7 Deterministic Golden Evaluation Gate (EVAL-001 through EVAL-011)."""

from __future__ import annotations

import json
from pathlib import Path

from evals.runner import run_parallel_eval_grid


def test_golden_eval_suite_and_multi_engine_scorecard(tmp_path: Path) -> None:
    """Verify EVAL-001..EVAL-011 trajectories and Primary/Secondary/Tertiary scorecard."""
    json_out = tmp_path / "scorecard.json"
    md_out = tmp_path / "scorecard.md"
    report = run_parallel_eval_grid(
        golden_path=Path("evals/golden_cases.json"),
        output_json=json_out,
        output_md=md_out,
    )
    assert report["total_cases"] == 11
    assert len(report["engines"]) == 3
    for row in report["engines"]:
        assert row["cases_passed"] == 11
        assert row["pass_rate"] == 1.0
        assert row["trajectory_accuracy"] == 1.0

    assert json_out.is_file()
    assert md_out.is_file()
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["total_cases"] == 11
