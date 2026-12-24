"""Small helpers for talking to web services."""
import requests

from . import config

ERRORS = {401: "401: check your API key",
          403: "403: refused (check your API key)",
          429: "429: rate limit reached, try again later"}


def get(url, headers=None, **kwargs):
    return requests.get(url, headers={"User-Agent": config.USER_AGENT, **(headers or {})},
                        timeout=config.HTTP_TIMEOUT, **kwargs)


def describe_error(exc):
    """A short message that never contains URLs or keys."""
    if isinstance(exc, requests.Timeout):
        return "Timed out"
    if isinstance(exc, requests.ConnectionError):
        return "Could not connect"
    response = getattr(exc, "response", None)
    if response is not None:
        return ERRORS.get(response.status_code, f"HTTP {response.status_code}")
    return type(exc).__name__
