"""Investigate one indicator: pick the right lookups, run them together, score."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import config, lookups, scoring
from .iocs import HASH_TYPES, defang, detect_type, host_of, is_internal, understand

_history_lock = threading.Lock()


class Investigator:
    def __init__(self, store, vt_max_wait=None):
        self.store = store
        self.virustotal = lookups.VirusTotal(vt_max_wait)

    def plan(self, value, ioc_type):
        """Which live services make sense for this kind of indicator."""
        steps = []
        if ioc_type == "ipv4":
            steps.append(("Shodan InternetDB", lambda: lookups.internetdb(value)))
        if ioc_type in HASH_TYPES:
            steps.append(("CIRCL hashlookup", lambda: lookups.hashlookup(value, ioc_type)))
        if ioc_type in ("domain", "url"):
            host = value if ioc_type == "domain" else host_of(value)
            if detect_type(host) == "domain":
                steps.append(("DNS", lambda: lookups.dns(host, self.store)))
                steps.append(("Domain registry (RDAP)", lambda: lookups.domain_age(host)))
            elif detect_type(host) == "ipv4":
                steps.append(("Shodan InternetDB", lambda: lookups.internetdb(host)))
        if ioc_type != "cve":
            if config.VT_API_KEY:
                steps.append(("VirusTotal",
                              lambda: self.virustotal.check(value, ioc_type)))
            if config.ABUSEIPDB_KEY and ioc_type == "ipv4":
                steps.append(("AbuseIPDB", lambda: lookups.abuseipdb(value)))
            if config.MISP_URL and config.MISP_KEY:
                steps.append(("MISP", lambda: lookups.misp(value)))
        return steps

    def investigate(self, text):
        """Return a report, or None if the text is not a recognised indicator."""
        value, ioc_type = understand(text)
        if ioc_type == "unknown":
            return None

        if is_internal(value, ioc_type):
            findings = [lookups.finding("Privacy guard", "skipped",
                                        "Kept on your computer, nothing was sent")]
            risk, verdict, flagged, answered = 0, "INTERNAL", 0, 0
        else:
            findings = lookups.feed_findings(self.store, value, ioc_type)
            with ThreadPoolExecutor(max_workers=6) as pool:
                findings += pool.map(lambda step: lookups.safely(*step),
                                     self.plan(value, ioc_type))
            risk, verdict, flagged, answered = scoring.combine(findings)

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ioc": value,
            "defanged": defang(value, ioc_type),
            "ioc_type": ioc_type,
            "risk_score": risk,
            "verdict": verdict,
            "flagged": flagged,
            "answered": answered,
            "advice": scoring.advice(verdict, ioc_type),
            "findings": findings,
        }


def save_history(report, path=None):
    path = path or config.DATA_DIR / "history.jsonl"
    with _history_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(report) + "\n")


def recent_history(limit=30, path=None):
    path = path or config.DATA_DIR / "history.jsonl"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    reports = {}
    for line in reversed(lines):  # newest first, one entry per indicator
        try:
            report = json.loads(line)
            reports.setdefault(report["ioc"], report)
        except (ValueError, KeyError, TypeError):
            continue
        if len(reports) == limit:
            break
    return list(reports.values())
