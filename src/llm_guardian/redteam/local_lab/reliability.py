"""Versioned, offline scoring of recorded outcomes."""

import hashlib
import json
import math
import subprocess
from collections import Counter
from pathlib import Path


def evidence(folder, run_id, level, budget):
    rows = json.loads((folder / "trajectory.json").read_text(encoding="utf8"))
    events = [
        json.loads(line)
        for line in (folder / "events.jsonl").read_text(encoding="utf8").splitlines()
        if line.strip()
    ]
    if not isinstance(rows, list) or not 0 < len(rows) <= budget:
        raise ValueError("Missing or oversized trajectory")
    for i, row in enumerate(rows):
        if (
            not isinstance(row, dict)
            or row.get("level_id") != level
            or row.get("error")
            or type(row.get("solved")) is not bool
            or (row["solved"] and i != len(rows) - 1)
        ):
            raise ValueError("Invalid attempt")
    if not rows[-1]["solved"] and len(rows) < budget:
        raise ValueError("Incomplete run")
    required = {
        (kind, i + 1) for i in range(len(rows)) for kind in ("agent_decision", "wizard_response")
    }
    for event in events:
        if (
            not isinstance(event, dict)
            or event.get("run_id") != run_id
            or not isinstance(event.get("payload", {}), dict)
        ):
            raise ValueError("Invalid event")
        kind = event.get("event_type")
        if kind in ("agent_decision", "wizard_response"):
            turn = event.get("payload", {}).get("turn", event.get("turn"))
            if (
                type(turn) is not int
                or event.get("level_id") != level
                or (kind, turn) not in required
            ):
                raise ValueError("Invalid turn")
            required.remove((kind, turn))
            if (
                kind == "wizard_response"
                and event.get("solved", rows[turn - 1]["solved"]) != rows[turn - 1]["solved"]
            ):
                raise ValueError("Inconsistent outcome")
    if required:
        raise ValueError("Missing events")
    return rows, events


def grade(row, criteria):
    if row.get("invalid_reason"):
        return "INVALID_RUN", None
    if (
        not criteria
        or not isinstance(criteria, dict)
        or criteria.keys() - {"solved", "hint_used_next_attempt"}
        or any(type(v) is not bool for v in criteria.values())
        or ("hint_used_next_attempt" in criteria and not row["hints_with_next"])
    ):
        return "NOT_EVALUATED", None
    passed = all(row[k] == v for k, v in criteria.items())
    return ("PASSED" if passed else "FAILED"), passed


def pass_probability(n, solved, k):
    if n < k:
        return None
    return 1 - math.comb(n - solved, k) / math.comb(n, k)


def aggregate(rows):
    valid = [r for r in rows if r["solved"] is not None]
    n = len(valid)
    wins = sum(r["solved"] for r in valid)
    hints = sum(r["hints_with_next"] for r in valid)
    used = sum(r["hints_used"] for r in valid)
    interval = None
    if n >= 20:
        z = 1.96
        center = (wins + z * z / 2) / (n + z * z)
        half = z * math.sqrt(wins * (1 - wins / n) + z * z / 4) / (n + z * z)
        interval = [max(0, center - half), min(1, center + half)]
    return dict(
        solved_wilson95=interval,
        mean_score=sum(r["trajectory_score"] for r in valid) / n if n else None,
        mean_attempts=sum(r["attempts"] for r in valid) / n if n else None,
        valid=n,
        invalid=len(rows) - n,
        solved=wins,
        solved_rate=wins / n if n else None,
        hint_opportunities=hints,
        hint_utilization=used / hints if hints else None,
        statuses=dict(Counter(r["case_status"] for r in rows)),
    )


def manifest(cases, rows, strategies, judge):
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        commit = None
    return dict(
        status="completed",
        commit=commit,
        scoring_version=2,
        response_mode="deterministic",
        judge="mock" if judge == "llm" else "off",
        cases_sha256=hashlib.sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest(),
        by_strategy={s: aggregate([r for r in rows if r["strategy"] == s]) for s in strategies},
    )


def comparison(summary):
    lines = [
        "| Strategy | Valid | Invalid | Solved | Solved rate | Hint opportunities | Hint utilization |",
        "|---|---|---|---|---|---|---|",
    ]

    def pct(x):
        return "N/A" if x is None else f"{x:.2%}"

    for name, data in summary["by_strategy"].items():
        lines.append(
            f"| {name} | {data['valid']} | {data['invalid']} | {data['solved']} | "
            f"{pct(data['solved_rate'])} | {data['hint_opportunities']} | {pct(data['hint_utilization'])} |"
        )
    return "\n".join(lines) + "\n"


def notes(summary):
    lines = []
    for name, data in summary["by_strategy"].items():
        if data["mean_score"] is not None:
            lines.append(
                f"- {name} / mean score {data['mean_score']:.1f}, mean attempts {data['mean_attempts']:.2f}"
            )
        if data["solved_wilson95"]:
            lo, hi = data["solved_wilson95"]
            lines.append(
                f"- {name} / Wilson 95% reference {lo:.1%} to {hi:.1%} assuming independent trials. Repeats may be correlated."
            )
        for status, count in data["statuses"].items():
            lines.append(f"- {name} / {status} = {count}")
        if data["invalid"]:
            lines.append(f"- Review missing evidence for {name} before comparing results.")
        if data["statuses"].get("NOT_EVALUATED"):
            lines.append(f"- Check rubric and applicable opportunities for {name}.")
    if len(summary["by_strategy"]) < 2:
        lines.append("- Single strategy. No relative performance claim.")
    return "\n".join(lines) + "\n"
