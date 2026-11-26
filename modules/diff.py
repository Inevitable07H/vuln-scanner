"""Diff the current scan's findings against the most recent previous run."""

import json
from pathlib import Path


def _finding_key(f: dict) -> tuple:
    return (f.get("rule"), f.get("target") or f.get("header", {}).get("alg"), f.get("detail", "")[:80])


def _load_previous_run(target_dir: Path, current_timestamp: str) -> dict | None:
    run_files = sorted(
        [p for p in target_dir.glob("*.json") if p.stem != current_timestamp],
        key=lambda p: p.stem,
    )
    if not run_files:
        return None
    return json.loads(run_files[-1].read_text())


def diff_against_last_run(target_dir: Path, current_run: dict) -> dict | None:
    previous = _load_previous_run(target_dir, current_run["timestamp"])
    if previous is None:
        return None

    prev_keys = {_finding_key(f) for f in previous.get("findings", [])}
    curr_findings = current_run.get("findings", [])
    new_findings = [f for f in curr_findings if _finding_key(f) not in prev_keys]

    return {
        "compared_against": previous["timestamp"],
        "new_findings": new_findings,
    }
