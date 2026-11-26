"""IDOR tester: given multiple authenticated sessions and a list of
(endpoint, id) combinations, cross-test each session against every ID and
flag cases where a session can access an object it shouldn't own."""

import hashlib
import logging
import time

logger = logging.getLogger("vulnscan")


def _owner_of(idval: str, sessions: list[dict]) -> str | None:
    for s in sessions:
        if idval in [str(i) for i in s.get("owns_ids", [])]:
            return s["name"]
    return None


def test_target(target: dict, sessions: list[dict], http_session, delay: float, timeout: int) -> list[dict]:
    findings = []
    url_template = target["url_template"]
    method = target.get("method", "GET").upper()

    # response_cache lets us do basic response diffing: same status, different
    # body across sessions for the same ID can indicate a subtler IDOR than a
    # flat allow/deny (e.g. a 200 that leaks different users' data).
    response_cache: dict[tuple, dict] = {}

    for idval in target["ids"]:
        idval = str(idval)
        owner = _owner_of(idval, sessions)

        for session in sessions:
            url = url_template.format(id=idval)
            try:
                resp = http_session.request(method, url, headers=session["headers"], timeout=timeout)
            except Exception as e:
                logger.debug(f"Request failed for {session['name']} -> {url}: {e}")
                continue

            time.sleep(delay)

            body_hash = hashlib.sha256(resp.content).hexdigest()[:12]
            response_cache[(idval, session["name"])] = {
                "status": resp.status_code, "hash": body_hash, "length": len(resp.content),
            }

            is_own_id = owner == session["name"]
            accessed_successfully = resp.status_code < 400

            if accessed_successfully and owner is not None and not is_own_id:
                findings.append({
                    "target": target["name"],
                    "severity": "critical",
                    "rule": "IDOR — cross-session object access",
                    "detail": (
                        f"Session '{session['name']}' successfully accessed object id={idval}, "
                        f"which belongs to session '{owner}'. "
                        f"({method} {url} -> {resp.status_code})"
                    ),
                })
            elif accessed_successfully and owner is None:
                findings.append({
                    "target": target["name"],
                    "severity": "medium",
                    "rule": "Possible ID enumeration (ownership unknown)",
                    "detail": (
                        f"Session '{session['name']}' successfully accessed object id={idval} "
                        f"with no declared owner in config — verify manually whether this ID "
                        f"should be accessible to this session. ({method} {url} -> {resp.status_code})"
                    ),
                })

    # Response diffing: same status code across sessions for the same ID, but
    # different content — can indicate data leakage even without a status-code
    # giveaway.
    ids_seen = {k[0] for k in response_cache}
    for idval in ids_seen:
        entries = {sess: v for (i, sess), v in response_cache.items() if i == idval}
        statuses = {v["status"] for v in entries.values()}
        hashes = {v["hash"] for v in entries.values()}
        if len(statuses) == 1 and list(statuses)[0] < 400 and len(hashes) > 1:
            findings.append({
                "target": target["name"],
                "severity": "low",
                "rule": "Response content differs across sessions for same ID (review manually)",
                "detail": (
                    f"id={idval}: all sessions got status {list(statuses)[0]} but different response "
                    f"content ({len(hashes)} distinct bodies seen). Could be expected per-user "
                    f"personalization, or could be a subtler data leak — check manually."
                ),
            })

    return findings


def run_idor_tests(config: dict, http_session, delay: float = 0.3, timeout: int = 15) -> list[dict]:
    all_findings = []
    for target in config["targets"]:
        logger.info(f"Testing target: {target['name']} ({target['method']} {target['url_template']})")
        findings = test_target(target, config["sessions"], http_session, delay, timeout)
        logger.info(f"      -> {len(findings)} finding(s)")
        all_findings.extend(findings)
    return all_findings
