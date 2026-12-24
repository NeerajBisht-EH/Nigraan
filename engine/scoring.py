"""Turn findings into one risk score, a verdict and plain advice.

Risk = the strongest source score, plus 5 for every other source that also
scores it 40 or more (independent agreement), capped at 100.
"""
from .iocs import HASH_TYPES

ADVICE = {
    "HIGH": "Block it. Search your logs for it and check any machine that touched it.",
    "MEDIUM": "Investigate before you block: look at your logs and the context.",
    "LOW": "Keep an eye on it. Block only if other evidence supports that.",
    "NOT LISTED": "No source reports it. That does not prove it is safe.",
    "UNKNOWN": "No source could judge it. Check the notes below before trusting it.",
    "INTERNAL": "Private or internal address. It was not sent to any outside service.",
}
SPECIFIC = {
    ("HIGH", "cve"): "Patch now: attackers are already using this flaw.",
    ("HIGH", "url"): "Block the link and its domain, then find out who opened it.",
    ("HIGH", "domain"): "Block the domain in DNS or your proxy, then check who visited it.",
    ("HIGH", "file"): "Isolate any machine that has this file and remove it.",
    ("NOT LISTED", "cve"): "Not known to be under attack. Still patch it on your normal schedule.",
}


def verdict_for(risk, answered):
    if risk >= 70:
        return "HIGH"
    if risk >= 40:
        return "MEDIUM"
    if risk > 0:
        return "LOW"
    return "NOT LISTED" if answered else "UNKNOWN"


def combine(findings):
    """Return (risk, verdict, number of sources flagging, number that answered)."""
    flags = sorted((f["score"] for f in findings if f["status"] == "listed" and f["score"]),
                   reverse=True)
    answered = sum(f["status"] in ("listed", "clean", "info") for f in findings)
    risk = 0
    if flags:
        agreeing = sum(score >= 40 for score in flags[1:])
        risk = min(100, flags[0] + 5 * agreeing)
    return risk, verdict_for(risk, answered), len(flags), answered


def advice(verdict, ioc_type):
    family = "file" if ioc_type in HASH_TYPES else ioc_type
    return SPECIFIC.get((verdict, family), ADVICE[verdict])
