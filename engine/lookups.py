"""Live lookups about one indicator. Each returns a "finding".

status: listed  = this source flags it        clean = checked, not listed
        info    = useful context only         unknown = source has no data
        error   = the request failed          skipped = not asked
"""
import base64
import json
import socket
import threading
import time
from datetime import datetime, timezone

import requests

from . import config
from .iocs import (clean, detect_type, host_of, parent_domains, platform_of,
                   registered_domain)
from .net import describe_error, get

# Lists of machines that *serve* bad things (the others list machines that attack)
SERVER_LISTS = ("Spamhaus DROP", "Feodo Tracker", "URLhaus", "ThreatFox")

# Sites where one address serves millions of unrelated users. A bad link there
# must not make the whole site look bad.
SHARED_HOSTS = {
    "bit.ly", "cdn.discordapp.com", "discord.com", "docs.google.com", "drive.google.com",
    "dropbox.com", "firebasestorage.googleapis.com", "forms.gle", "github.com", "gitlab.com",
    "google.com", "media.discordapp.net", "mega.nz", "onedrive.live.com", "pastebin.com",
    "raw.githubusercontent.com", "s3.amazonaws.com", "sites.google.com",
    "storage.googleapis.com", "t.co", "t.me", "tinyurl.com", "www.dropbox.com",
    "www.google.com", "www.mediafire.com",
}


def finding(source, status, summary, score=None, link=None, link_label="", **details):
    def tidy(value):
        return [clean(v) for v in value] if isinstance(value, list) else clean(value)
    return {"source": source, "status": status, "score": score, "link": link,
            "link_label": link_label or f"Open {source}", "summary": clean(summary),
            "details": {k: tidy(v) for k, v in details.items() if v not in (None, "", [])}}


# ---------- the live lists ----------

def spellings(url):
    """The address itself first, then the other ways of writing the same page:
    http or https, with or without the last slash."""
    rest = url.partition("://")[2]
    endings = [rest]
    if "/" in rest and "?" not in rest:
        endings.append(rest[:-1] if rest.endswith("/") else rest + "/")
    return list(dict.fromkeys([url, *(f"{s}://{e}" for e in endings for s in ("https", "http"))]))


def feed_findings(store, value, ioc_type):
    """What the downloaded lists say. One finding per list, using its strongest match."""
    same = spellings(value) if ioc_type == "url" else [value]
    hits = [(key, entry, "exact") for spelling in same for key, entry in store.exact(spelling)]
    if ioc_type == "ipv4":
        hits += [(k, e, "network") for k, e in store.networks(value)]
        hits += [(k, e, "serves") for k, e in store.by_host(value)]
    elif ioc_type == "domain" and value not in SHARED_HOSTS:
        hits += [(k, e, "serves") for k, e in store.by_host(value)]
    elif ioc_type == "url":
        host = host_of(value)
        if host not in SHARED_HOSTS:
            hits += [(k, e, "same-site") for k, e in store.by_host(host) if e["value"] not in same]
            hits += [(k, e, "host") for k, e in store.exact(host)]
            if detect_type(host) == "ipv4":
                hits += [(k, e, "host") for k, e in store.networks(host)]

    # a listed domain also covers the names under it (login.<listed> and so on)
    name = value if ioc_type == "domain" else host_of(value) if ioc_type == "url" else ""
    if detect_type(name) == "domain" and name not in SHARED_HOSTS:
        hits += [(k, e, "parent") for parent in parent_domains(name) if parent not in SHARED_HOSTS
                 for k, e in store.exact(parent) if e["type"] == "domain"]

    best = {}
    for key, entry, how in hits:
        # a link is judged less harshly when only its site, not the link, is listed
        partial = how == "same-site" or (how == "host" and entry["type"] != "domain")
        score = min(entry["score"], 60) if partial else entry["score"]
        if key not in best or score > best[key][0]:
            best[key] = (score, entry, how)

    findings = []
    for key, (score, entry, how) in best.items():
        prefix = {"exact": "Listed",
                  "network": f"Inside the listed network {entry['value']}",
                  "serves": "This address hosts listed links",
                  "parent": f"It sits under the listed domain {entry['value']}",
                  "host": "The link's site is listed",
                  "same-site": "Other links on this site are listed"}[how]
        feed = store.feeds[key]
        findings.append(finding(feed.name, "listed", f"{prefix}: {entry['label']}", score,
                                feed.home, "About this list", listed_on=entry["seen"],
                                **entry["info"]))
    if findings:
        return findings

    relevant = sum(ioc_type in feed.covers and bool(store.state[key]["items"])
                   for key, feed in store.feeds.items())
    if not relevant:
        covering = any(ioc_type in feed.covers and store.enabled(feed)
                       for feed in store.feeds.values())
        why = ("The lists for this type could not be downloaded yet" if covering
               else "No downloaded list covers this type (file lists need an abuse.ch key)")
        return [finding("Live threat lists", "skipped", why)]
    if ioc_type == "cve":
        return [finding("CISA KEV", "clean", "Not on CISA's list of flaws being attacked now")]
    lists = f"any of the {relevant} lists that cover" if relevant > 1 else "the list that covers"
    return [finding("Live threat lists", "clean", f"Not on {lists} this type")]


# ---------- keyless services ----------

def internetdb(ip):
    """Shodan InternetDB: open ports and known weaknesses of an address."""
    resp = get(f"https://internetdb.shodan.io/{ip}")
    if resp.status_code == 404:
        return finding("Shodan InternetDB", "unknown", "No scan data for this address")
    resp.raise_for_status()
    data = resp.json()
    tags = data.get("tags") or []
    score = (80 if "c2" in tags else 70 if {"malware", "doublepulsar"} & set(tags)
             else 60 if "compromised" in tags else None)
    ports, weaknesses = data.get("ports") or [], data.get("vulns") or []
    summary = f"{len(ports)} open port(s), {len(weaknesses)} known weakness(es)"
    if score:
        summary += f", tagged {', '.join(tags)}"
    return finding("Shodan InternetDB", "listed" if score else "info", summary, score,
                   f"https://www.shodan.io/host/{ip}", open_ports=ports, tags=tags,
                   hostnames=(data.get("hostnames") or [])[:5], weaknesses=weaknesses[:10])


def hashlookup(value, ioc_type):
    """CIRCL hashlookup: is this a known software file or a known bad one?"""
    resp = get(f"https://hashlookup.circl.lu/lookup/{ioc_type}/{value}",
               headers={"Accept": "application/json"})
    if resp.status_code == 404:
        return finding("CIRCL hashlookup", "unknown", "File not in this database")
    resp.raise_for_status()
    data = resp.json()
    name = data.get("FileName") or "unnamed file"
    if data.get("KnownMalicious"):
        return finding("CIRCL hashlookup", "listed",
                       f"Known malicious file (reported by {data['KnownMalicious']})", 85,
                       file=name, size_bytes=data.get("FileSize"))
    return finding("CIRCL hashlookup", "info",
                   f"Known file in public software collections: {name}", file=name)


_registries = {}
_registries_lock = threading.Lock()


def rdap_server(ending):
    """The registry that answers for '.com', '.in'..., from IANA's official directory."""
    with _registries_lock:
        if not _registries:
            cache = config.DATA_DIR / "rdap_servers.json"
            try:
                if time.time() - cache.stat().st_mtime > 7 * 86400:
                    raise OSError("old copy")
                _registries.update(json.loads(cache.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                resp = get("https://data.iana.org/rdap/dns.json")
                resp.raise_for_status()
                for endings, urls in resp.json()["services"]:
                    _registries.update({name: urls[0].rstrip("/") for name in endings})
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(json.dumps(_registries), encoding="utf-8")
        return _registries.get(ending)


def domain_age(domain):
    """RDAP registry data. Very new domains are a common sign of phishing."""
    platform = platform_of(domain)
    if platform:
        return finding("Domain registry (RDAP)", "unknown",
                       f"Page on the free hosting platform {platform}: "
                       "anyone can create one, so age tells nothing")
    name = registered_domain(domain)
    ending = name.rsplit(".", 1)[-1]
    server = rdap_server(ending)
    if not server:
        return finding("Domain registry (RDAP)", "unknown",
                       f".{ending} has no public registry lookup")
    resp = get(f"{server}/domain/{name}", headers={"Accept": "application/rdap+json"})
    if resp.status_code == 404:
        return finding("Domain registry (RDAP)", "unknown", f"No public registry data for {name}")
    resp.raise_for_status()
    data = resp.json()
    events = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events", [])}
    created = events.get("registration", "")[:10]
    if not created:
        return finding("Domain registry (RDAP)", "unknown", "No registration date available")
    born = datetime.strptime(created, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    days = (datetime.now(timezone.utc) - born).days
    score = 50 if days < 30 else 35 if days < 90 else None
    summary = (f"{name} was registered only {days} days ago" if score
               else f"{name} has existed since {created[:4]}")
    return finding("Domain registry (RDAP)", "listed" if score else "info", summary, score,
                   registered=created, registrar=_registrar(data))


def _registrar(data):
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for field in (entity.get("vcardArray") or [None, []])[1]:
                if field[0] == "fn":
                    return field[3]
    return None


def dns(domain, store):
    """Where does the name point, and is that address on a list?"""
    try:
        addresses = sorted({r[4][0] for r in socket.getaddrinfo(domain, None, socket.AF_INET)})
    except (socket.gaierror, UnicodeError):
        return finding("DNS", "unknown", "Does not resolve right now (offline or taken down)")
    listed = [(f["score"], ip, f["source"]) for ip in addresses
              for f in feed_findings(store, ip, "ipv4") if f["status"] == "listed"]
    serving = [match for match in listed if match[2] in SERVER_LISTS]
    if serving:
        score, ip, source = max(serving)
        return finding("DNS", "listed", f"Points to {ip}, which is on {source}",
                       min(50, score), addresses=addresses)
    note = ""
    if listed:
        _, ip, source = max(listed)
        # a list of attacking machines says little about the websites hosted there
        note = f". {ip} is on {source}, but big hosts are shared, so this proves nothing"
    return finding("DNS", "info", f"Points to {', '.join(addresses[:3])}{note}",
                   addresses=addresses)


# ---------- optional services (need your own key) ----------

class VirusTotal:
    COLLECTIONS = {"ipv4": "ip_addresses", "md5": "files", "sha1": "files",
                   "sha256": "files", "domain": "domains", "url": "urls"}
    GUI = {"ip_addresses": "ip-address", "files": "file", "domains": "domain", "urls": "url"}

    def __init__(self, max_wait=None):
        self.max_wait = max_wait  # web app: skip instead of making the page wait
        self._next_call = 0.0
        self._lock = threading.Lock()

    def check(self, value, ioc_type):
        collection = self.COLLECTIONS[ioc_type]
        ident = value
        if collection == "urls":
            ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        with self._lock:  # free keys allow 4 calls a minute
            wait = self._next_call - time.monotonic()
            if self.max_wait is not None and wait > self.max_wait:
                return finding("VirusTotal", "skipped",
                               f"Free limit is 4 a minute. Try again in {int(wait)} seconds")
            if wait > 0:
                time.sleep(wait)
            self._next_call = time.monotonic() + config.VT_RATE_LIMIT_SLEEP
        resp = get(f"https://www.virustotal.com/api/v3/{collection}/{ident}",
                   headers={"x-apikey": config.VT_API_KEY})
        if resp.status_code == 404:
            return finding("VirusTotal", "unknown", "VirusTotal has never seen this")
        resp.raise_for_status()
        data = resp.json()["data"]
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        bad, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
        score = min(100, bad * 4 + suspicious * 2 + max(0, -attrs.get("reputation", 0)) // 2)
        return finding("VirusTotal", "listed" if score else "clean",
                       f"{bad} of {sum(stats.values())} engines call it malicious",
                       score or None,
                       f"https://www.virustotal.com/gui/{self.GUI[collection]}/"
                       f"{data.get('id', ident)}",
                       suspicious=suspicious, reputation=attrs.get("reputation"),
                       owner=attrs.get("as_owner"), country=attrs.get("country"))


def abuseipdb(ip):
    resp = get("https://api.abuseipdb.com/api/v2/check",
               headers={"Key": config.ABUSEIPDB_KEY, "Accept": "application/json"},
               params={"ipAddress": ip, "maxAgeInDays": 90})
    resp.raise_for_status()
    data = resp.json()["data"]
    score = data.get("abuseConfidenceScore", 0)
    return finding("AbuseIPDB", "listed" if score else "clean",
                   f"{score}% abuse confidence from {data.get('totalReports', 0)} report(s)",
                   score or None, f"https://www.abuseipdb.com/check/{ip}",
                   country=data.get("countryCode"), isp=data.get("isp"),
                   usage=data.get("usageType"))


def misp(value):
    resp = requests.post(f"{config.MISP_URL}/attributes/restSearch",
                         headers={"Authorization": config.MISP_KEY, "Accept": "application/json"},
                         json={"returnFormat": "json", "value": value, "includeEventTags": True},
                         timeout=config.HTTP_TIMEOUT, verify=config.MISP_VERIFY_SSL)
    resp.raise_for_status()
    attributes = resp.json().get("response", {}).get("Attribute", [])
    if not attributes:
        return finding("MISP", "clean", "Not in your MISP server")
    base = 55 if any(a.get("to_ids") for a in attributes) else 30
    return finding("MISP", "listed", f"{len(attributes)} match(es) in your MISP server",
                   min(100, base + 10 * (len(attributes) - 1)),
                   events=sorted({str(a.get("event_id")) for a in attributes}),
                   tags=sorted({t["name"] for a in attributes for t in a.get("Tag", [])}))


def safely(name, lookup):
    """Run one lookup. A failing source must never stop the others."""
    try:
        return lookup()
    except Exception as exc:
        return finding(name, "error", describe_error(exc))
