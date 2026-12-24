"""Measure how often Nigraan is right, using test data it does NOT use as a source.

    python tests/accuracy.py               # full run, about 4 minutes, needs internet
    python tests/accuracy.py --sample 20   # quick run

Writes ACCURACY.md. API keys in .env are ignored unless you pass --with-keys.
"""
import argparse
import csv
import hashlib
import io
import itertools
import json
import random
import socket
import sys
import threading
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import config, lookups, scoring  # noqa: E402
from engine.feeds import FeedStore  # noqa: E402
from engine.investigate import Investigator  # noqa: E402
from engine.iocs import (defang, detect_type, is_internal, platform_of,  # noqa: E402
                         registered_domain)
from engine.net import get  # noqa: E402

RESOLVERS = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
             "208.67.222.222", "208.67.220.220"]
ACT = ("HIGH", "MEDIUM")


def download(url):
    resp = get(url)
    resp.raise_for_status()
    return resp


def attacker_ips(url):
    lines = (line.strip() for line in download(url).text.splitlines())
    return sorted({ip for ip in lines if detect_type(ip) == "ipv4" and not is_internal(ip, "ipv4")})


def on_lists(store, value, kind="ipv4"):
    """Verdict from the downloaded lists alone, so thousands of indicators can be tested."""
    findings = lookups.feed_findings(store, value, kind)
    risk, verdict, _, _ = scoring.combine(findings)
    return {"defanged": defang(value, kind), "verdict": verdict, "risk_score": risk,
            "findings": findings}


def researcher_reports():
    """Indicators that security researchers posted during the last week (TweetFeed)."""
    text = download("https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv").text
    found = {"domain": set(), "url": set(), "sha256": set()}
    for row in csv.reader(io.StringIO(text)):
        # PhishStats is skipped: it is also one of Phishing Army's own sources
        if len(row) >= 4 and row[1] != "PhishStats" and row[2] in found:
            if detect_type(row[3]) == row[2]:
                found[row[2]].add(row[3])
    return {kind: sorted(values) for kind, values in found.items()}


def popular_sites(count):
    archive = zipfile.ZipFile(io.BytesIO(download("https://tranco-list.eu/top-1m.csv.zip").content))
    with archive.open(archive.namelist()[0]) as handle:
        return [line.decode().strip().split(",")[1] for line in itertools.islice(handle, count)]


def legitimate_ips(domains):
    found = list(RESOLVERS)
    for domain in domains:
        try:
            address = socket.getaddrinfo(domain, None, socket.AF_INET)[0][4][0]
        except (socket.gaierror, UnicodeError):
            continue
        if address not in found:
            found.append(address)
    return found


def system_files():
    """SHA-256 of ordinary programs installed on this computer."""
    hashes = []
    for path in sorted(Path("/usr/bin").glob("*")):
        if path.is_file() and not path.is_symlink():
            try:
                hashes.append(hashlib.sha256(path.read_bytes()).hexdigest())
            except OSError:
                pass
    return hashes


def be_polite():
    """Slow down the free services so a few hundred lookups don't abuse them."""
    real_age, real_ports, lock, ages = lookups.domain_age, lookups.internetdb, threading.Lock(), {}

    def domain_age(domain):
        if platform_of(domain):
            return real_age(domain)
        name = registered_domain(domain)
        if name not in ages:
            with lock:
                time.sleep(0.5)
            ages[name] = real_age(domain)
        return ages[name]

    def internetdb(ip):
        with lock:
            time.sleep(0.2)
        return real_ports(ip)

    lookups.domain_age, lookups.internetdb = domain_age, internetdb


def percent(part, whole):
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", type=int, default=100, help="size of each test set")
    parser.add_argument("--with-keys", action="store_true", help="use the API keys in .env")
    args = parser.parse_args()
    if not args.with_keys:
        config.VT_API_KEY = config.ABUSEIPDB_KEY = config.ABUSECH_AUTH_KEY = ""
        config.MISP_URL = ""
    rng = random.Random(7)
    size = args.sample

    def pick(values, count=size):
        return rng.sample(values, min(count, len(values)))

    print("Updating Nigraan's lists…")
    store = FeedStore()
    store.refresh(force=True)
    live = [s["name"] for s in store.status() if s["state"] == "online"]
    print("Collecting test data from independent sources…")
    reports, top = researcher_reports(), popular_sites(size * 100)
    popular = top[:size * 2]
    good_domains = pick(popular)
    ip_lists = {
        "Attacking IPs, GreenSnow (whole list)":
            attacker_ips("https://blocklist.greensnow.co/greensnow.txt"),
        "Attacking IPs, Binary Defense (whole list)":
            attacker_ips("https://www.binarydefense.com/banlist.txt")}
    to_check = {"Phishing and malware domains (researcher reports)": pick(reports["domain"]),
                "Phishing and malware links (researcher reports)": pick(reports["url"]),
                "Malware file hashes (researcher reports)": pick(reports["sha256"])}
    good = {"Popular domains (Tranco top list)": good_domains,
            "Popular home-page links": [f"https://{d}/" for d in good_domains],
            "Legitimate IPs (DNS resolvers, big sites)": pick(legitimate_ips(popular)),
            "Ordinary system programs (this computer)": pick(system_files())}

    be_polite()
    investigator = Investigator(store)
    results = {name: [on_lists(store, ip) for ip in ips] for name, ips in ip_lists.items()}
    # a listed domain also covers the names under it: watch for false alarms there too
    under = "Names under popular sites, such as mail.… (lists only)"
    results[under] = [on_lists(store, f"mail.{d}", "domain") for d in top]
    for name, values in {**to_check, **good}.items():
        print(f"  checking {len(values):>4}  {name}")
        with ThreadPoolExecutor(max_workers=5) as pool:
            results[name] = [r for r in pool.map(investigator.investigate, values) if r]

    bad = [*ip_lists, *to_check]
    catchers, errors, alarms = Counter(), Counter(), []
    for name, checked in results.items():
        for report in checked:
            errors.update(f["source"] for f in report["findings"] if f["status"] == "error")
            if report["verdict"] not in ACT:
                continue
            strong = [f for f in report["findings"] if f["status"] == "listed" and f["score"] >= 40]
            if name in bad:
                catchers.update(f["source"] for f in strong)
            else:
                why = "; ".join(f"{f['source']}: {f['summary']}" for f in strong)
                alarms.append(f"- `{report['defanged']}` ({report['verdict']}): {why}")

    def acted(names):
        return sum(r["verdict"] in ACT for n in names for r in results[n])

    out = ["# How accurate is Nigraan?", "",
           f"Measured on {date.today():%d %B %Y} with "
           f"{'the keys in .env' if args.with_keys else 'no API keys (the default install)'}. "
           f"Lists online: {', '.join(live)}.", "",
           "The test data comes from sources Nigraan does not download. The same threat can "
           "still appear in both; that overlap is what coverage means.", "",
           "## Threats it should catch", "",
           "| Test set | Tested | Caught (HIGH or MEDIUM) | Weak signal (LOW) | Missed |",
           "|---|---|---|---|---|"]
    for name in bad:
        checked = results[name]
        low = sum(r["verdict"] == "LOW" for r in checked)
        caught = acted([name])
        out.append(f"| {name} | {len(checked)} | **{percent(caught, len(checked))}** ({caught}) | "
                   f"{percent(low, len(checked))} | "
                   f"{percent(len(checked) - caught - low, len(checked))} |")
    out += ["", "## Harmless things it should leave alone", "",
            "| Test set | Tested | False alarms (HIGH or MEDIUM) | Weak signal (LOW) |",
            "|---|---|---|---|"]
    for name in [*good, under]:
        checked = results[name]
        low = sum(r["verdict"] == "LOW" for r in checked)
        wrong = acted([name])
        out.append(f"| {name} | {len(checked)} | **{percent(wrong, len(checked))}** ({wrong}) | "
                   f"{percent(low, len(checked))} |")
    web = [name for name in bad if "domains" in name or "links" in name]
    age_only = sum(
        r["verdict"] in ACT and {f["source"] for f in r["findings"]
                                 if f["status"] == "listed" and f["score"] >= 40}
        == {"Domain registry (RDAP)"} for name in web for r in results[name])
    out += ["", "Attacking IPs and the names under popular sites are matched against the "
                "downloaded lists only, so that thousands can be tested (for attacking IPs, "
                "Shodan added nothing in a 200-address trial).",
            "", f"**Worth knowing:** {age_only} of the {acted(web)} domains and links caught were "
                "caught *only* because the domain was brand new. That is a rule of thumb, "
                "not proof, and it can also flag a new, honest website."]
    out += ["", "## Which source did the catching", "",
            "| Source | Caught threats it flagged |", "|---|---|"]
    out += [f"| {source} | {count} |" for source, count in catchers.most_common()]
    out += ["", "## False alarms in this run", ""]
    out += alarms[:15] or ["None."]
    out += ["", "## Lookups that failed during the run", "",
            ", ".join(f"{s}: {n}" for s, n in errors.most_common()) or "None.", "",
            "## How to read these numbers", "",
            "- They describe one day. Lists change hourly, so run the test again before you "
            "quote a figure.",
            "- The harmless set is very popular sites and standard programs, which is the easy "
            "case. Small or unusual sites may get more false alarms.",
            "- The threat sets are reports from other people. A few may be wrong or already "
            "cleaned up.",
            "- A miss means no source knew about it yet. That is why NOT LISTED never means safe.",
            "- The risk scores are sensible rules chosen by hand, not a trained or certified model."]
    (ROOT / "ACCURACY.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    config.DATA_DIR.mkdir(exist_ok=True)
    (config.DATA_DIR / "accuracy_raw.json").write_text(json.dumps(results), encoding="utf-8")
    print("\n" + "\n".join(out))


if __name__ == "__main__":
    main()
