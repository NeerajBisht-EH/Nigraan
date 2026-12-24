"""Send reports to a SIEM: the Elasticsearch bulk API or any webhook."""
import json

import requests

from . import config


def _document(report):
    # details differ from source to source; store them as text so that
    # Elasticsearch never rejects a document over conflicting field types
    findings = [{**f, "details": json.dumps(f["details"])} for f in report["findings"]]
    return {**report, "findings": findings}


def push_elastic(reports):
    """Index the reports. Returns (ok, message)."""
    if not config.ES_URL:
        return False, "ES_URL is not set in .env"
    lines = []
    for report in reports:
        lines.append(json.dumps({"index": {"_index": config.ES_INDEX}}))
        lines.append(json.dumps(_document(report)))
    auth = (config.ES_USER, config.ES_PASS) if config.ES_USER and config.ES_PASS else None
    try:
        resp = requests.post(f"{config.ES_URL}/_bulk", params={"refresh": "true"},
                             data=("\n".join(lines) + "\n").encode("utf-8"),
                             headers={"Content-Type": "application/x-ndjson"},
                             auth=auth, verify=config.ES_VERIFY_SSL,
                             timeout=config.HTTP_TIMEOUT)
        resp.raise_for_status()
        rejected = resp.json().get("errors")
    except (requests.RequestException, ValueError) as exc:
        return False, f"Elasticsearch push failed: {type(exc).__name__}"
    if rejected:
        return False, "Elasticsearch rejected some documents"
    return True, f"{len(reports)} document(s) indexed in '{config.ES_INDEX}'"


def push_webhook(reports):
    if not config.WEBHOOK_URL:
        return False, "WEBHOOK_URL is not set in .env"
    payload = {"source": "nigraan", "event_count": len(reports), "events": reports}
    try:
        resp = requests.post(config.WEBHOOK_URL, json=payload, timeout=config.HTTP_TIMEOUT)
    except requests.RequestException as exc:
        # never print the error text: webhook URLs often contain a secret token
        return False, f"Webhook push failed: {type(exc).__name__}"
    if not resp.ok:
        return False, f"Webhook push failed: HTTP {resp.status_code}"
    return True, f"{len(reports)} event(s) sent to the webhook"
