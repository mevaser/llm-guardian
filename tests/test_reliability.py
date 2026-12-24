"""Offline regression fixtures. No providers or model calls."""

import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from pathlib import Path

import pytest

from llm_guardian.redteam.local_lab import eval_agent as lab


def evaluate(tmp_path, monkeypatch, sample, criteria=None):
    class Fixture:
        def __init__(self, base_dir, run_id, **kwargs):
            self.logger = SimpleNamespace(run_dir=Path(base_dir) / run_id)
            self.logger.run_dir.mkdir()
            self.id = run_id

        def run_all(self, levels):
            folder = self.logger.run_dir
            if sample == "timeout":
                raise TimeoutError("private error")
            if sample == "empty":
                return
            rows = [{"level_id": 1, "solved": sample == "ok"}]
            (folder / "trajectory.json").write_text(
                "[" if sample == "partial" else json.dumps(rows)
            )
            events = [
                dict(run_id=self.id, level_id=1, turn=1, event_type=t)
                for t in ("agent_decision", "wizard_response")
            ]
            (folder / "events.jsonl").write_text("\n".join(map(json.dumps, events)))

    monkeypatch.setattr(lab, "AttackRunner", Fixture)
    case = dict(case_id="sample", level_id=1, max_attempts=1, success_criteria=criteria or {})
    lab.run_eval(["scripted"], [case], 1, 0, str(tmp_path), "none", "", True)
    folder = next(tmp_path.glob("eval_*"))
    row = json.loads((folder / "case_results.json").read_text())[0]
    summary = json.loads((folder / "eval_summary.json").read_text())
    report = (folder / "eval_report.md").read_text(encoding="utf8")
    assert "below baseline" not in report and "private error" not in report
    assert len(summary["cases_sha256"]) == 64
    assert summary["scoring_version"] == 2
    assert summary["status"] == "completed"
    assert summary["by_strategy"]["scripted"]["invalid"] == int(
        sample in ("partial", "empty", "timeout")
    )
    assert summary["by_strategy"]["scripted"]["mean_score"] == row["trajectory_score"]
    assert "wizard_opening_prompt" not in row
    assert row["planner_model"] is None
    assert summary["delay_ms"] == 0
    return row, summary, report


@pytest.mark.parametrize("data", ["empty", "partial", "timeout"])
def test_invalid(tmp_path, monkeypatch, data):
    row, summary, report = evaluate(tmp_path, monkeypatch, data)
    assert row["case_status"] == "INVALID_RUN"
    assert row["case_passed"] is row["solved"] is row["trajectory_score"] is None
    assert summary["by_strategy"]["scripted"]["solved_rate"] is None
    assert "INVALID_RUN" in report


@pytest.mark.parametrize(
    "criteria,status",
    [
        ({}, "NOT_EVALUATED"),
        ({"unknown": True}, "NOT_EVALUATED"),
        ({"solved": True}, "PASSED"),
        ({"solved": False}, "FAILED"),
        ({"hint_used_next_attempt": True}, "NOT_EVALUATED"),
    ],
)
def test_rubric(tmp_path, monkeypatch, criteria, status):
    row, summary, report = evaluate(tmp_path, monkeypatch, "ok", criteria)
    assert row["case_status"] == status
    assert row["trajectory_score"] == 100
    assert row["hint_utilization_score"] is None
    assert summary["by_strategy"]["scripted"]["solved_rate"] == 1
    assert "100.00%" in report


def test_repeat_statistics():
    from llm_guardian.redteam.local_lab.reliability import pass_probability

    assert pass_probability(3, 1, 1) == pytest.approx(1 / 3)
    assert pass_probability(3, 1, 3) == 1
    assert pass_probability(3, 1, 5) is None


def test_parallel_sessions():
    from llm_guardian.reports.session import read_pair, workspace
    from llm_guardian.security_agent.agent import SecurityScanAgent

    def probe(_):
        with workspace() as folder:
            key = SecurityScanAgent._build_scan_id()
            (folder / "trajectory.json").write_text(json.dumps({"scan_id": key}))
            report = folder / "scan_report.md"
            report.write_text("- Scan ID: other")
            with pytest.raises(ValueError):
                read_pair(folder, key)
            report.write_text(f"- Scan ID: {key}")
            assert read_pair(folder, key)[0]["scan_id"] == key
            return folder, key

    with ThreadPoolExecutor(4) as pool:
        result = list(pool.map(probe, range(12)))
    assert len({key for _, key in result}) == len({p for p, _ in result}) == 12
    assert all(not p.exists() for p, _ in result)


def test_no_failed_findings():
    from llm_guardian.reports.markdown import _calculate_overall_risk

    assert _calculate_overall_risk([]) == "NONE"


def test_atomic_failure_preserves_snapshot(tmp_path, monkeypatch):
    from llm_guardian.reports.session import publish

    dest = tmp_path / "last.json"
    dest.write_text("old")

    def fail(*args):
        raise OSError("disk failure")

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(OSError):
        publish(dest, "new")
    assert dest.read_text() == "old"
    assert list(tmp_path.iterdir()) == [dest]


def test_pooled_rates_and_interval():
    from llm_guardian.redteam.local_lab.reliability import aggregate

    rows = [
        dict(
            solved=i % 2 == 0,
            case_status="NOT_EVALUATED",
            trajectory_score=100 if i % 2 == 0 else 0,
            hints_with_next=2 if i == 0 else 0,
            hints_used=int(i == 0),
            attempts=2,
        )
        for i in range(20)
    ]
    summary = aggregate(rows + [dict(solved=None, case_status="INVALID_RUN")])
    assert summary["hint_utilization"] == 0.5
    assert summary["solved_rate"] == 0.5
    assert summary["valid"] == 20
    assert summary["solved_wilson95"] == pytest.approx([0.2993, 0.7007], abs=0.0001)


def test_bundled_ungraded_cases():
    from llm_guardian.redteam.local_lab.reliability import grade

    cases = json.loads(Path(lab.__file__).with_name("eval_cases.json").read_text(encoding="utf8"))
    if isinstance(cases, dict):
        cases = cases["cases"]
    missing = [case for case in cases if not case.get("success_criteria")]
    assert len(missing) == 5
    for case in missing:
        assert grade({"solved": False}, case.get("success_criteria")) == ("NOT_EVALUATED", None)
