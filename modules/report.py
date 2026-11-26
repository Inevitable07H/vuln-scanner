"""Write a human-readable Markdown report for a vuln scan run."""

from collections import Counter
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _fmt(f: dict) -> str:
    sev = f.get("severity", "low").upper()
    target = f.get("target")
    prefix = f"[{target}] " if target else ""
    return f"- **[{sev}]** {prefix}{f['rule']} — {f['detail']}"


def write_report(reports_dir: Path, current_run: dict, diff_result: dict | None) -> Path:
    label = current_run["label"]
    timestamp = current_run["timestamp"]
    report_path = reports_dir / f"{label}_{timestamp}.md"

    findings = current_run["findings"]
    counts = Counter(f.get("severity", "low") for f in findings)

    lines = [
        f"# Vulnerability Scan Report — {current_run['scan_type'].upper()}",
        f"_Run: {timestamp}_",
        "",
        "## Summary",
        f"- Total findings: {len(findings)}",
    ]
    for sev in SEVERITY_ORDER:
        if counts.get(sev):
            lines.append(f"  - {sev.capitalize()}: {counts[sev]}")
    lines.append("")

    if diff_result:
        lines += [
            f"## New since {diff_result['compared_against']}",
            f"- New findings: {len(diff_result['new_findings'])}",
            "",
        ]
        if diff_result["new_findings"]:
            lines += [_fmt(f) for f in diff_result["new_findings"]]
            lines.append("")
    else:
        lines.append("_Baseline run — no previous scan to compare against._\n")

    if findings:
        lines.append("## All findings")
        lines += [_fmt(f) for f in findings]
    else:
        lines.append("No findings. Either the target is solid, or the test coverage needs expanding.")

    report_path.write_text("\n".join(lines))
    return report_path
