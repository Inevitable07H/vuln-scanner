"""Shared helpers: logging, redaction, HTTP session with sane defaults."""

import logging

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger("vulnscan")


def setup_logging(verbose: bool, log_file=None):
    level = logging.DEBUG if verbose else logging.INFO
    handlers = [logging.StreamHandler()]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        handlers=handlers,
        force=True,
    )


def redact_token(token: str, keep: int = 8) -> str:
    """Show just enough of a JWT to identify it without exposing the whole thing."""
    if len(token) <= keep * 2:
        return "*" * len(token)
    return f"{token[:keep]}...{token[-keep:]}"


def make_session(timeout: int = 15) -> requests.Session:
    """A requests Session with retry/backoff for transient network issues."""
    session = requests.Session()
    retries = Retry(total=3, backoff_factor=0.5, status_forcelist=[502, 503, 504])
    session.mount("https://", HTTPAdapter(max_retries=retries))
    session.mount("http://", HTTPAdapter(max_retries=retries))
    session.request = _with_default_timeout(session.request, timeout)
    return session


def _with_default_timeout(request_func, timeout):
    def wrapper(*args, **kwargs):
        kwargs.setdefault("timeout", timeout)
        return request_func(*args, **kwargs)
    return wrapper
