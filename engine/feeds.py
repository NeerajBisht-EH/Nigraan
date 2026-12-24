"""Live threat feeds: download public lists, cache them, and search them."""
import ipaddress
import json
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date, timedelta

import requests

from . import config
from .iocs import clean, detect_type, host_of, normalize
from .net import describe_error


def item(value, ioc_type, score, label, seen="", **info):
    """One listed indicator. score = how strongly a listing suggests danger (0-100)."""
    return {"value": clean(value), "type": ioc_type, "score": score, "label": clean(label),
            "seen": clean(seen),
            "info": {k: clean(v) for k, v in info.items() if v not in (None, "")}}


def ip_list(text, score, label):
    """Plain-text lists with one IP address per line."""
    lines = (line.strip() for line in text.splitlines())
    return [item(line, "ipv4", score, label) for line in lines if detect_type(line) == "ipv4"]


# ---------- one parser per feed ----------

def parse_openphish(resp):
    return [item(normalize(line, "url"), "url", 85, "Phishing page")
            for line in resp.text.split() if line.startswith("http")]


def parse_phishingarmy(resp):
    test_entries = ("amiprotected.it", "www.amiprotected.it")
    return [item(line, "domain", 75, "Phishing domain")
            for line in resp.text.split("\n")
            if line and not line.startswith("#") and line not in test_entries
            and detect_type(line) == "domain"]


def parse_urlhaus(resp):
    items = []
    for row in resp.json()["urls"]:
        online = row.get("url_status") == "online"
        tags = ", ".join(row.get("tags") or [])
        label = f"Malware download ({row.get('url_status', 'unknown')})"
        items.append(item(normalize(row["url"], "url"), "url", 90 if online else 70,
                          f"{label}: {tags}" if tags else label,
                          seen=(row.get("date_added") or "")[:10]))
    return items


def parse_threatfox(resp):
    data = resp.json()
    if data.get("query_status") != "ok":
        raise ValueError(data.get("query_status"))
    types = {"ip:port": "ipv4", "domain": "domain", "url": "url",
             "md5_hash": "md5", "sha1_hash": "sha1", "sha256_hash": "sha256"}
    items = []
    for row in data["data"]:
        ioc_type, value, port = types.get(row.get("ioc_type")), row.get("ioc", ""), None
        if row.get("ioc_type") == "ip:port":
            value, _, port = value.rpartition(":")
        if not ioc_type or detect_type(value) != ioc_type:
            continue
        confidence = int(row.get("confidence_level") or 50)
        items.append(item(normalize(value, ioc_type), ioc_type, max(40, min(100, confidence)),
                          f"{row.get('malware_printable') or 'Malware'}: "
                          f"{row.get('threat_type') or 'indicator'}",
                          seen=(row.get("first_seen") or "")[:10],
                          confidence=confidence, port=port))
    return items


def parse_feodo(resp):
    return [item(row["ip_address"], "ipv4", 90 if row.get("status") == "online" else 70,
                 f"{row.get('malware') or 'Botnet'} command server ({row.get('status')})",
                 seen=(row.get("first_seen") or "")[:10], country=row.get("country"),
                 port=row.get("port"), network=row.get("as_name"))
            for row in resp.json()]


def parse_drop(resp):
    rows = (json.loads(line) for line in resp.text.splitlines() if line.strip())
    return [item(row["cidr"], "cidr", 90, "Network controlled by criminals",
                 reference=row.get("sblid"))
            for row in rows if "cidr" in row]


def parse_blocklistde(resp):
    return ip_list(resp.text, 65, "SSH password-guessing attacker")


def parse_et(resp):
    return ip_list(resp.text, 65, "Compromised machine")


def parse_cins(resp):
    return ip_list(resp.text, 55, "Poor attack record")


def parse_dshield(resp):
    return [item(row["ip"], "ipv4", 55, "One of today's busiest attackers",
                 seen=row.get("lastseen", ""), reports=row.get("count"),
                 targets=row.get("attacks"))
            for row in resp.json()]


def parse_tor(resp):
    return ip_list(resp.text, 30, "Tor exit node")


def parse_kev(resp):
    items = []
    for row in resp.json()["vulnerabilities"]:
        ransomware = row.get("knownRansomwareCampaignUse") == "Known"
        vendor, product = row["vendorProject"], row["product"]
        if not product.lower().startswith(vendor.lower()):
            product = f"{vendor} {product}"
        items.append(item(row["cveID"], "cve", 95 if ransomware else 90,
                          f"{product}: exploited in real attacks",
                          seen=row.get("dateAdded", ""), name=row.get("vulnerabilityName"),
                          fix=row.get("requiredAction"), fix_by=row.get("dueDate"),
                          used_by_ransomware="yes" if ransomware else "not known"))
    return items


@dataclass(frozen=True)
class Feed:
    key: str
    name: str
    url: str
    parser: Callable
    every: int              # seconds between downloads, to respect the provider
    covers: tuple           # indicator types this list can speak about
    meaning: str
    home: str
    blocklist: bool = True  # suitable for an exported blocklist
    needs_key: bool = False


HOUR = 3600
IP = ("ipv4",)
FEEDS = [
    Feed("openphish", "OpenPhish", "https://openphish.com/feed.txt",
         parse_openphish, 3 * HOUR, ("url", "domain"), "Live phishing pages",
         "https://openphish.com"),
    Feed("phishingarmy", "Phishing Army",
         "https://phishing.army/download/phishing_army_blocklist_extended.txt",
         parse_phishingarmy, 4 * HOUR, ("url", "domain"), "Known phishing domains",
         "https://phishing.army"),
    Feed("urlhaus", "URLhaus", "https://urlhaus-api.abuse.ch/v1/urls/recent/",
         parse_urlhaus, 600, ("url", "domain", "ipv4"), "Links that deliver malware",
         "https://urlhaus.abuse.ch", needs_key=True),
    Feed("threatfox", "ThreatFox", "https://threatfox-api.abuse.ch/api/v1/",
         parse_threatfox, 900, ("ipv4", "domain", "url", "md5", "sha1", "sha256"),
         "Indicators tied to malware families", "https://threatfox.abuse.ch", needs_key=True),
    Feed("feodo", "Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
         parse_feodo, HOUR, IP, "Botnet command servers", "https://feodotracker.abuse.ch"),
    Feed("drop", "Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json",
         parse_drop, 12 * HOUR, IP, "Networks controlled by criminals",
         "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"),
    Feed("blocklistde", "blocklist.de", "https://lists.blocklist.de/lists/ssh.txt",
         parse_blocklistde, HOUR, IP, "SSH password-guessing attackers",
         "https://www.blocklist.de"),
    Feed("et", "Emerging Threats",
         "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
         parse_et, 6 * HOUR, IP, "Compromised machines", "https://rules.emergingthreats.net"),
    Feed("cins", "CINS Army", "https://cinsscore.com/list/ci-badguys.txt",
         parse_cins, 3 * HOUR, IP, "Addresses with a poor attack record", "https://cinsscore.com"),
    Feed("dshield", "SANS DShield", "https://isc.sans.edu/api/sources/attacks/100{date}?json",
         parse_dshield, HOUR, IP, "Busiest attacking addresses", "https://isc.sans.edu",
         blocklist=False),
    Feed("tor", "Tor exit nodes", "https://check.torproject.org/torbulkexitlist",
         parse_tor, HOUR, IP, "Anonymity network exits (not bad by themselves)",
         "https://www.torproject.org", blocklist=False),
    Feed("kev", "CISA KEV",
         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
         parse_kev, 6 * HOUR, ("cve",), "Software flaws being attacked now",
         "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", blocklist=False),
]


def download(feed):
    headers = {"User-Agent": config.USER_AGENT}
    if feed.needs_key:
        headers["Auth-Key"] = config.ABUSECH_AUTH_KEY
    urls = [feed.url.replace("{date}", "")]
    if "{date}" in feed.url:  # the provider also accepts the day written out
        today = date.today()
        urls += [feed.url.format(date=f"/{today.isoformat()}"),
                 feed.url.format(date=f"/{(today - timedelta(days=1)).isoformat()}")]
    failure = ValueError("empty list")
    for url in urls:
        try:
            if feed.key == "threatfox":
                resp = requests.post(url, headers=headers, timeout=60,
                                     json={"query": "get_iocs", "days": 3})
            else:
                resp = requests.get(url, headers=headers, timeout=60)
            resp.raise_for_status()
            items = feed.parser(resp)
        except (requests.RequestException, ValueError, KeyError) as error:
            failure = error
            continue
        if items or feed.key == "feodo":  # Feodo can really be empty
            return items
        failure = ValueError("empty list")
    raise failure


class FeedStore:
    """Holds every downloaded list and answers 'is this indicator on any of them?'"""

    RETRY = 300  # after a failed download, try again in 5 minutes

    def __init__(self, cache_file=None, feeds=FEEDS):
        self.cache_file = cache_file or config.DATA_DIR / "feeds_cache.json"
        self.feeds = {feed.key: feed for feed in feeds}
        self.state = {key: {"items": [], "updated": 0, "tried": 0, "error": None}
                      for key in self.feeds}
        self.version = 0
        self.on_change = None  # called after new lists arrive
        self._latest = None
        self._lock = threading.Lock()         # protects self.state
        self._refreshing = threading.Lock()   # only one refresh at a time
        self._load_cache()
        self._build_index()

    def enabled(self, feed):
        return not feed.needs_key or bool(config.ABUSECH_AUTH_KEY)

    def due(self, feed, now):
        state = self.state[feed.key]
        wait = self.RETRY if state["error"] else feed.every
        return self.enabled(feed) and now - state["tried"] >= wait

    def refresh(self, force=False, on_done=None):
        """Download every list that is due. Returns how many were tried."""
        with self._refreshing:
            now = time.time()
            due = [f for f in self.feeds.values()
                   if self.enabled(f) and (force or self.due(f, now))]
            if not due:
                return 0
            with ThreadPoolExecutor(max_workers=6) as pool:
                for feed, items, error in pool.map(self._fetch, due):
                    self._store(feed, items, error, now)
                    if on_done:
                        on_done(feed, items, error)
            self._build_index()
            self._save_cache()
            if self.on_change:
                self.on_change()
            return len(due)

    def start(self):
        """Keep the lists fresh in the background while the web app runs."""
        def loop():
            while True:
                try:
                    self.refresh()
                except Exception as exc:  # keep the refresher alive whatever happens
                    print(f"Feed refresh failed: {exc}")
                time.sleep(30)
        threading.Thread(target=loop, daemon=True).start()

    def _fetch(self, feed):
        try:
            return feed, download(feed), None
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            return feed, None, describe_error(exc)

    def _store(self, feed, items, error, now):
        with self._lock:
            state = self.state[feed.key]
            state["tried"], state["error"] = now, error
            if items is None:
                return  # a failed download keeps the previous list
            known = {i["value"]: i["added"] for i in state["items"]}
            for entry in items:
                entry["added"] = known.get(entry["value"], now)  # when we first saw it
            state["items"], state["updated"] = items, now

    def _build_index(self):
        exact, hosts, networks = {}, {}, []
        with self._lock:
            snapshot = [(key, state["items"]) for key, state in self.state.items()]
        for key, items in snapshot:
            for entry in items:
                if entry["type"] == "cidr":
                    try:
                        networks.append((ipaddress.ip_network(entry["value"]), (key, entry)))
                    except ValueError:
                        pass
                    continue
                exact.setdefault(entry["value"], []).append((key, entry))
                if entry["type"] == "url":
                    hosts.setdefault(host_of(entry["value"]), []).append((key, entry))
        self._index = (exact, hosts, networks)
        self.version += 1
        self._latest = None

    def exact(self, value):
        return self._index[0].get(value, [])

    def by_host(self, host):
        return self._index[1].get(host, [])

    def networks(self, ip):
        address = ipaddress.ip_address(ip)
        return [entry for network, entry in self._index[2] if address in network]

    def latest(self):
        """Every listed item, new arrivals first, taking turns so one big list can't flood the top."""
        if self._latest is None:
            merged = []
            with self._lock:
                for key, state in self.state.items():
                    ranked = sorted(state["items"], key=lambda i: (i["added"], i["seen"]),
                                    reverse=True)
                    merged += [(-entry["added"], rank, key, entry)
                               for rank, entry in enumerate(ranked)]
            merged.sort(key=lambda row: row[:3])
            self._latest = [(key, entry) for _, _, key, entry in merged]
        return self._latest

    def status(self):
        rows = []
        with self._lock:
            for key, feed in self.feeds.items():
                state = self.state[key]
                if not self.enabled(feed):
                    condition = "needs-key"
                elif state["error"]:
                    condition = "error"
                else:
                    condition = "online" if state["updated"] else "waiting"
                rows.append({"key": key, "name": feed.name, "meaning": feed.meaning,
                             "home": feed.home, "every": feed.every, "state": condition,
                             "count": len(state["items"]), "updated": state["updated"],
                             "error": state["error"]})
        return rows

    def _load_cache(self):
        try:
            cached = json.loads(self.cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(cached, dict):
            return  # damaged: the lists are simply downloaded again
        for key, state in cached.items():
            feed = self.feeds.get(key)
            # a list that needs a key is not used once the key has been removed
            if (feed and self.enabled(feed) and isinstance(state, dict)
                    and isinstance(state.get("items"), list)):
                self.state[key].update(state)
                if feed.needs_key and self.state[key]["error"]:
                    self.state[key]["tried"] = 0  # the key may have been fixed: try again

    def _save_cache(self):
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                text = json.dumps(self.state)
            temporary = self.cache_file.with_suffix(".tmp")
            temporary.write_text(text, encoding="utf-8")
            temporary.replace(self.cache_file)
        except OSError as exc:
            print(f"Could not save the feed cache: {exc}")
