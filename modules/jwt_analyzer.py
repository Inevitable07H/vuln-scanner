"""JWT vulnerability analyzer.

Offline (always runs, no network needed):
  - alg: none detection
  - missing/invalid exp claim
  - weak HMAC secret brute force against a built-in wordlist
  - sensitive-looking keys in the payload (JWTs are base64, not encrypted)

Active (only runs if --test-url is given — sends forged tokens to a live
endpoint you're authorized to test):
  - alg: none acceptance
  - RS256 -> HS256 algorithm confusion (requires the server's public key)
"""

import base64
import hashlib
import hmac
import json
import logging
import time
from pathlib import Path

import requests

logger = logging.getLogger("vulnscan")

SENSITIVE_KEY_PATTERNS = [
    "password", "ssn", "social_security", "credit_card", "card_number",
    "secret", "api_key", "private_key", "cvv", "pin",
]


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode_jwt_unverified(token: str) -> tuple[dict, dict, str]:
    """Decode a JWT's header and payload without verifying the signature.
    Returns (header, payload, signature_b64). Raises ValueError if malformed."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"Not a valid JWT (expected 3 dot-separated parts, got {len(parts)})")

    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError) as e:
        raise ValueError(f"Could not decode header/payload: {e}")

    return header, payload, parts[2]


def check_alg_none(header: dict) -> dict | None:
    alg = header.get("alg", "")
    if alg.lower() == "none":
        return {
            "rule": "alg: none",
            "severity": "critical",
            "detail": "Token header specifies alg=none. If the server honors this, "
                      "signature verification can be bypassed entirely by stripping the signature.",
        }
    return None


def check_exp_claim(payload: dict) -> dict | None:
    if "exp" not in payload:
        return {
            "rule": "Missing exp claim",
            "severity": "medium",
            "detail": "Token has no expiration claim — once issued, it may be valid forever "
                      "if the server doesn't enforce expiry some other way.",
        }
    exp = payload["exp"]
    if isinstance(exp, (int, float)) and exp < time.time():
        return {
            "rule": "Expired token still structurally valid",
            "severity": "info",
            "detail": "This specific token has already expired (informational — not a vuln by itself).",
        }
    return None


def check_sensitive_payload_data(payload: dict) -> list[dict]:
    findings = []
    for key in payload:
        key_lower = str(key).lower()
        for pattern in SENSITIVE_KEY_PATTERNS:
            if pattern in key_lower:
                findings.append({
                    "rule": "Sensitive data in JWT payload",
                    "severity": "medium",
                    "detail": f"Payload key '{key}' looks sensitive. JWT payloads are base64-encoded, "
                              f"NOT encrypted — anyone who can read the token can read this value.",
                })
                break
    return findings


def brute_force_hmac_secret(token: str, header: dict, wordlist_path: Path) -> dict | None:
    """Try common secrets against an HS256/HS384/HS512 token's signature."""
    alg = header.get("alg", "")
    if not alg.upper().startswith("HS"):
        return None

    hash_fn = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg.upper())
    if not hash_fn:
        return None

    parts = token.strip().split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    target_sig = parts[2]

    if not wordlist_path.exists():
        logger.warning(f"Wordlist not found at {wordlist_path}, skipping brute force")
        return None

    candidates = [
        line.strip() for line in wordlist_path.read_text().splitlines() if line.strip()
    ]

    for secret in candidates:
        computed = hmac.new(secret.encode(), signing_input, hash_fn).digest()
        if _b64url_encode(computed) == target_sig:
            return {
                "rule": "Weak HMAC secret",
                "severity": "critical",
                "detail": f"Token signature matches a common wordlist secret: '{secret}'. "
                          f"Anyone can forge valid tokens for this server.",
            }

    return None


def forge_alg_none_token(header: dict, payload: dict) -> str:
    forged_header = dict(header)
    forged_header["alg"] = "none"
    h = _b64url_encode(json.dumps(forged_header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    return f"{h}.{p}."


def forge_hs256_confusion_token(header: dict, payload: dict, public_key_pem: str) -> str:
    """Algorithm confusion: sign an RS256-style token with HS256, using the
    server's RSA public key (which is often not secret) as the HMAC key."""
    forged_header = dict(header)
    forged_header["alg"] = "HS256"
    h = _b64url_encode(json.dumps(forged_header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(public_key_pem.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


def active_test_forged_token(url: str, header_name: str, forged_token: str,
                              baseline_status: int, timeout: int = 15) -> dict:
    """Send a forged token to a live endpoint and compare against the baseline
    (unauthenticated / invalid-token) response status."""
    try:
        resp = requests.get(url, headers={header_name: f"Bearer {forged_token}"}, timeout=timeout)
    except requests.RequestException as e:
        return {"error": str(e)}

    accepted = resp.status_code < 400 and resp.status_code != baseline_status
    return {
        "status_code": resp.status_code,
        "accepted": accepted,
        "response_length": len(resp.content),
    }


def analyze_jwt(token: str, wordlist_path: Path, test_url: str = None,
                 test_header: str = "Authorization", public_key_path: Path = None,
                 timeout: int = 15) -> dict:
    header, payload, signature = decode_jwt_unverified(token)

    findings = []
    for check in (check_alg_none(header), check_exp_claim(payload)):
        if check:
            findings.append(check)
    findings.extend(check_sensitive_payload_data(payload))

    brute_result = brute_force_hmac_secret(token, header, wordlist_path)
    if brute_result:
        findings.append(brute_result)

    active_results = {}
    if test_url:
        logger.info(f"Establishing baseline against {test_url}...")
        try:
            baseline = requests.get(test_url, timeout=timeout)
            baseline_status = baseline.status_code
        except requests.RequestException as e:
            logger.error(f"Could not reach {test_url} for baseline: {e}")
            baseline_status = None

        if baseline_status is not None:
            logger.info("Testing alg=none forged token against live endpoint...")
            forged_none = forge_alg_none_token(header, payload)
            result = active_test_forged_token(test_url, test_header, forged_none, baseline_status, timeout)
            active_results["alg_none"] = result
            if result.get("accepted"):
                findings.append({
                    "rule": "alg: none accepted by server (CONFIRMED)",
                    "severity": "critical",
                    "detail": f"Server returned {result['status_code']} for an unsigned alg=none token "
                              f"(baseline was {baseline_status}). This is an actively exploitable auth bypass.",
                })

            if public_key_path and header.get("alg", "").upper().startswith("RS"):
                logger.info("Testing RS256->HS256 algorithm confusion against live endpoint...")
                public_key_pem = public_key_path.read_text()
                forged_confusion = forge_hs256_confusion_token(header, payload, public_key_pem)
                result = active_test_forged_token(test_url, test_header, forged_confusion, baseline_status, timeout)
                active_results["alg_confusion"] = result
                if result.get("accepted"):
                    findings.append({
                        "rule": "RS256->HS256 algorithm confusion accepted by server (CONFIRMED)",
                        "severity": "critical",
                        "detail": f"Server accepted a token signed with HS256 using the RSA public key as "
                                  f"the HMAC secret (status {result['status_code']}, baseline {baseline_status}). "
                                  f"This is an actively exploitable auth bypass.",
                    })

    return {
        "header": header,
        "payload_keys": list(payload.keys()),
        "findings": findings,
        "active_test_results": active_results,
    }
