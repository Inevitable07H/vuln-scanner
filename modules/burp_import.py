"""Stub for importing endpoints from a Burp Suite or OWASP ZAP export.

Not implemented yet — hook is here so this can be wired in later without
touching the rest of the pipeline. The target shape to produce is the same
`targets` list consumed by config_loader.load_idor_config:

    [{"name": ..., "method": ..., "url_template": ..., "ids": [...]}, ...]

Likely approach when implemented:
  - Burp: parse the XML export (`<item>` entries), group requests by URL
    pattern with a numeric path segment, extract candidate IDs seen in
    traffic.
  - ZAP: parse the HAR or ZAP XML export similarly.
"""


def parse_burp_export(path) -> list[dict]:
    raise NotImplementedError(
        "Burp export import isn't built yet. Use a manual YAML config via "
        "config_loader.load_idor_config() for now — see config.example.yaml."
    )


def parse_zap_export(path) -> list[dict]:
    raise NotImplementedError(
        "ZAP export import isn't built yet. Use a manual YAML config via "
        "config_loader.load_idor_config() for now — see config.example.yaml."
    )
