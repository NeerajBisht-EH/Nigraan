"""Settings, read from environment variables or the .env file."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"

try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env", encoding="utf-8-sig")
except ImportError:
    pass  # .env support is optional; normal environment variables still work


def _get(name, default=""):
    return os.getenv(name, "").strip() or default


def _number(name, default, lowest, highest):
    """A mistyped number in .env must not stop the program: say so and use the default."""
    text = _get(name, str(default))
    try:
        value = float(text)
    except ValueError:
        value = None
    if value is None or not lowest <= value <= highest:
        print(f"Nigraan: {name}={text} is not a usable number, using {default}", file=sys.stderr)
        return float(default)
    return value


# downloaded lists and your check history
DATA_DIR = Path(_get("NIGRAAN_DATA") or ROOT / "data")


# All keys are optional. Nigraan works without any of them.
ABUSECH_AUTH_KEY = _get("ABUSECH_AUTH_KEY")
VT_API_KEY = _get("VT_API_KEY")
ABUSEIPDB_KEY = _get("ABUSEIPDB_KEY")
MISP_URL = _get("MISP_URL").rstrip("/")
MISP_KEY = _get("MISP_KEY")
MISP_VERIFY_SSL = _get("MISP_VERIFY_SSL", "true").lower() != "false"

ES_URL = _get("ES_URL").rstrip("/")
ES_USER = _get("ES_USER")
ES_PASS = _get("ES_PASS")
ES_INDEX = _get("ES_INDEX", "threat-intel-enriched")
ES_VERIFY_SSL = _get("ES_VERIFY_SSL", "true").lower() != "false"
WEBHOOK_URL = _get("WEBHOOK_URL")

VT_RATE_LIMIT_SLEEP = _number("VT_RATE_LIMIT_SLEEP", 15, 0, 600)
HTTP_TIMEOUT = _number("HTTP_TIMEOUT", 10, 0.1, 600)

# Some feed owners (SANS) ask for a contact address in the User-Agent
CONTACT_EMAIL = _get("CONTACT_EMAIL")
USER_AGENT = "Nigraan/2.0 (student threat-intel project{})".format(
    f"; {CONTACT_EMAIL}" if CONTACT_EMAIL else "")
