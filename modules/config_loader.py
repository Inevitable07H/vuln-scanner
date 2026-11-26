"""Load IDOR test configuration from a YAML file."""

from pathlib import Path

import yaml


def load_idor_config(path: Path) -> dict:
    """Load and lightly validate an IDOR test config.

    Expected shape:
        sessions:
          - name: userA
            headers: { Authorization: "Bearer <tokenA>" }
            owns_ids: ["1", "2"]
          - name: userB
            headers: { Authorization: "Bearer <tokenB>" }
            owns_ids: ["3", "4"]
        targets:
          - name: get_profile
            method: GET
            url_template: "https://api.example.com/users/{id}/profile"
            ids: ["1", "2", "3", "4", "5"]
    """
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    config = yaml.safe_load(path.read_text())
    if not config:
        raise ValueError("Config file is empty")

    sessions = config.get("sessions", [])
    targets = config.get("targets", [])

    if len(sessions) < 1:
        raise ValueError("Config must define at least one session")
    if not targets:
        raise ValueError("Config must define at least one target")

    for s in sessions:
        if "name" not in s or "headers" not in s:
            raise ValueError(f"Session missing 'name' or 'headers': {s}")
        s.setdefault("owns_ids", [])

    for t in targets:
        for field in ("name", "method", "url_template", "ids"):
            if field not in t:
                raise ValueError(f"Target missing '{field}': {t}")

    return {"sessions": sessions, "targets": targets}
