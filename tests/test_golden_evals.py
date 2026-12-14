"""Phase 7.7 Deterministic Golden Evaluation Gate (EVAL-001 through EVAL-020)."""

from __future__ import annotations

import json
from pathlib import Path

from evals.runner import run_parallel_eval_grid


def test_golden_eval_suite_and_multi_engine_scorecard(tmp_path: Path) -> None:
    """Verify EVAL-001..EVAL-020 trajectories and Primary/Secondary/Tertiary scorecard."""
    golden_path = Path("evals/golden_cases.json")
    expected_cases = len(json.loads(golden_path.read_text(encoding="utf-8"))["cases"])
    assert expected_cases >= 20

    json_out = tmp_path / "scorecard.json"
    md_out = tmp_path / "scorecard.md"
    report = run_parallel_eval_grid(
        golden_path=golden_path,
        output_json=json_out,
        output_md=md_out,
    )
    assert report["total_cases"] == expected_cases
    assert len(report["engines"]) == 3
    for row in report["engines"]:
        assert row["cases_passed"] == expected_cases
        assert row["pass_rate"] == 1.0
        assert row["trajectory_accuracy"] == 1.0

    assert json_out.is_file()
    assert md_out.is_file()
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["total_cases"] == expected_cases
