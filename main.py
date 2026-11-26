#!/usr/bin/env python3
"""
Vulnerability Scanner — JWT analysis + IDOR testing.

Usage:
    # JWT: offline analysis only
    python main.py jwt --token "eyJ..."
    python main.py jwt --token-file token.txt

    # JWT: offline + active test against a live endpoint you're authorized to test
    python main.py jwt --token "eyJ..." --test-url https://api.example.com/me

    # JWT: also test RS256->HS256 algorithm confusion (needs the server's public key)
    python main.py jwt --token "eyJ..." --test-url https://api.example.com/me --public-key server_public.pem

    # IDOR: cross-session object access testing from a config file
    python main.py idor --config config.yaml
"""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from modules.jwt_analyzer import analyze_jwt
from modules.config_loader import load_idor_config
from modules.idor_tester import run_idor_tests
from modules.diff import diff_against_last_run
from modules.report import write_report
from modules.pdf_report import write_pdf_report
from modules.utils import setup_logging, make_session, redact_token

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
DEFAULT_WORDLIST = BASE_DIR / "wordlists" / "common_jwt_secrets.txt"

logger = logging.getLogger("vulnscan")


def _finalize_run(scan_type: str, label: str, findings: list[dict], no_pdf: bool, extra: dict = None):
    DATA_DIR.mkdir(exist_ok=True)
    REPORTS_DIR.mkdir(exist_ok=True)
    target_dir = DATA_DIR / label
    target_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    current_run = {
        "scan_type": scan_type,
        "label": label,
        "timestamp": timestamp,
        "findings": findings,
        **(extra or {}),
    }

    run_file = target_dir / f"{timestamp}.json"
    run_file.write_text(json.dumps(current_run, indent=2, default=str))
    logger.info(f"Run saved to {run_file}")

    diff_result = diff_against_last_run(target_dir, current_run)
    if diff_result:
        logger.info(f"      -> {len(diff_result['new_findings'])} new finding(s) since last run")
    else:
        logger.info("      -> baseline run, nothing to diff against")

    report_path = write_report(REPORTS_DIR, current_run, diff_result)
    logger.info(f"Markdown report written to {report_path}")

    if not no_pdf:
        try:
            pdf_path = write_pdf_report(REPORTS_DIR, current_run, diff_result)
            logger.info(f"PDF report written to {pdf_path}")
        except Exception as e:
            logger.error(f"PDF generation failed (Markdown report is still available): {e}")

    critical = [f for f in findings if f.get("severity") == "critical"]
    if critical:
        logger.warning(f"{len(critical)} CRITICAL finding(s) — review the report immediately.")

    return current_run, diff_result


def cmd_jwt(args):
    if args.token:
        token = args.token
    elif args.token_file:
        token = Path(args.token_file).read_text().strip()
    else:
        print("[!] Provide --token or --token-file", file=sys.stderr)
        sys.exit(1)

    logger.info(f"Analyzing token: {redact_token(token)}")
    result = analyze_jwt(
        token,
        wordlist_path=Path(args.wordlist) if args.wordlist else DEFAULT_WORDLIST,
        test_url=args.test_url,
        test_header=args.test_header,
        public_key_path=Path(args.public_key) if args.public_key else None,
        timeout=args.timeout,
    )

    logger.info(f"Header: {result['header']}")
    logger.info(f"Payload keys: {result['payload_keys']}")
    logger.info(f"      -> {len(result['findings'])} finding(s)")

    _finalize_run("jwt", "jwt-scan", result["findings"], args.no_pdf,
                  extra={"header": result["header"], "payload_keys": result["payload_keys"]})


def cmd_idor(args):
    config = load_idor_config(Path(args.config))
    logger.info(f"Loaded {len(config['sessions'])} session(s), {len(config['targets'])} target(s)")

    http_session = make_session(timeout=args.timeout)
    findings = run_idor_tests(config, http_session, delay=args.delay, timeout=args.timeout)

    label = Path(args.config).stem
    _finalize_run("idor", label, findings, args.no_pdf)


def main():
    parser = argparse.ArgumentParser(description="JWT + IDOR vulnerability scanner")
    parser.add_argument("--verbose", action="store_true", help="Enable debug-level logging")
    subparsers = parser.add_subparsers(dest="command", required=True)

    jwt_parser = subparsers.add_parser("jwt", help="Analyze a JWT for common vulnerabilities")
    jwt_parser.add_argument("--token", help="JWT to analyze")
    jwt_parser.add_argument("--token-file", help="Path to a file containing the JWT")
    jwt_parser.add_argument("--test-url", help="Live endpoint to actively test forged tokens against "
                                                "(only use on targets you're authorized to test)")
    jwt_parser.add_argument("--test-header", default="Authorization",
                             help="Header name to send the forged token in (default: Authorization)")
    jwt_parser.add_argument("--public-key", help="Path to server's RSA public key PEM, "
                                                  "for RS256->HS256 confusion testing")
    jwt_parser.add_argument("--wordlist", help="Custom wordlist for weak-secret brute force")
    jwt_parser.add_argument("--timeout", type=int, default=15)
    jwt_parser.add_argument("--no-pdf", action="store_true")
    jwt_parser.set_defaults(func=cmd_jwt)

    idor_parser = subparsers.add_parser("idor", help="Cross-session IDOR testing from a config file")
    idor_parser.add_argument("--config", required=True, help="Path to YAML config (see config.example.yaml)")
    idor_parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests in seconds")
    idor_parser.add_argument("--timeout", type=int, default=15)
    idor_parser.add_argument("--no-pdf", action="store_true")
    idor_parser.set_defaults(func=cmd_idor)

    args = parser.parse_args()

    LOGS_DIR.mkdir(exist_ok=True)
    log_file = LOGS_DIR / f"{args.command}.log"
    setup_logging(args.verbose, log_file=log_file)

    try:
        args.func(args)
    except (FileNotFoundError, ValueError) as e:
        logger.error(str(e))
        sys.exit(1)
    except KeyboardInterrupt:
        logger.warning("Interrupted by user.")
        sys.exit(130)


if __name__ == "__main__":
    main()
