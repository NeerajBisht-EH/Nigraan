"""The web app: a small JSON API plus the files in web/. Standard library only."""
import csv
import io
import json
import re
import sys
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import config
from .investigate import recent_history, save_history
from .iocs import HASH_TYPES, PLATFORMS, defang, platform_of, refang, why_not

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/fonts/fraunces.woff2": ("fonts/fraunces.woff2", "font/woff2"),
    "/fonts/jakarta.woff2": ("fonts/jakarta.woff2", "font/woff2"),
}
PHISHING_LISTS = ("openphish", "phishingarmy")
KINDS = {"ip": ("ipv4", "cidr"), "url": ("url",), "domain": ("domain",),
         "hash": HASH_TYPES, "cve": ("cve",)}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'self'")

# Brand names that phishing pages often pretend to be
BRANDS = {
    "Facebook": ["facebook"], "Instagram": ["instagram"], "WhatsApp": ["whatsapp"],
    "Netflix": ["netflix"], "Amazon": ["amazon", "amaz0n"], "Apple": ["apple", "icloud"],
    "Microsoft": ["microsoft", "outlook", "office365", "onedrive"],
    "Google": ["google", "gmail"], "PayPal": ["paypal"], "DHL": ["dhl"],
    "Steam": ["steam"], "Roblox": ["roblox"], "Telegram": ["telegram"],
    "MetaMask": ["metamask"], "Coinbase": ["coinbase"], "Binance": ["binance"],
    "Ledger": ["ledger"], "Trezor": ["trezor"], "AT&T": ["att"], "SBI": ["sbi"],
}
# one pattern for all names; short ones like "att" must be whole words
_NAMES = {name: brand for brand, names in BRANDS.items() for name in names}
_BRAND_PATTERN = re.compile("(?<![a-z0-9])(" + "|".join(
    name + ("" if len(name) > 3 or name == "dhl" else "(?![a-z0-9])")
    for name in sorted(_NAMES, key=len, reverse=True)) + ")")


def brands_in(address):
    """Brand names used in a phishing address (a link or a bare domain)."""
    address = address.lower().partition("://")[2] or address.lower()
    host, slash, path = address.partition("/")
    platform = platform_of(host)
    if platform:
        host = host[: -len(platform)]
    elif host in PLATFORMS:
        host = ""
    return {_NAMES[match] for match in _BRAND_PATTERN.findall(host + slash + path)}


def row(store, key, entry):
    return {"value": entry["value"], "shown": defang(entry["value"], entry["type"]),
            "type": entry["type"], "feed": store.feeds[key].name, "label": entry["label"],
            "seen": entry["seen"], "score": entry["score"]}


def overview(store):
    by_type, brands, unique = Counter(), Counter(), set()
    newest, flaws, shown = [], [], Counter()
    for key, entry in store.latest():
        if key == "kev":
            flaws.append((entry["seen"], entry["value"], entry))
        elif len(newest) < 10 and shown[key] < 2 and key != "tor":
            newest.append(row(store, key, entry))
            shown[key] += 1  # one busy list must not fill the whole panel
        if (entry["type"], entry["value"]) in unique:
            continue
        unique.add((entry["type"], entry["value"]))
        by_type[entry["type"]] += 1
        if key in PHISHING_LISTS:
            brands.update(brands_in(entry["value"]))
    status = store.status()
    return {
        "total": len(unique),
        "by_type": by_type,
        "feeds": status,
        "online": sum(f["state"] == "online" for f in status),
        "available": sum(f["state"] != "needs-key" for f in status),
        "updated": max((f["updated"] for f in status), default=0),
        "newest": newest,
        "brands": brands.most_common(8),
        "flaws": [{**row(store, "kev", e), "name": e["info"].get("name", ""),
                   "ransomware": e["info"].get("used_by_ransomware")}
                  for _, _, e in sorted(flaws, key=lambda f: f[:2], reverse=True)[:6]],
    }


def filtered(store, feed="", kind="", query=""):
    query = refang(query).lower()
    for key, entry in store.latest():
        if feed and key != feed:
            continue
        if kind and entry["type"] not in KINDS.get(kind, ()):
            continue
        if query and query not in entry["value"].lower() and query not in entry["label"].lower():
            continue
        yield key, entry


def export(store, form, kind):
    """A blocklist (plain text) or a spreadsheet (CSV) from the trustworthy lists."""
    seen, rows = set(), []
    for key, entry in filtered(store, kind=kind):
        feed = store.feeds[key]
        usable = feed.blocklist or kind == "cve"
        if usable and entry["value"] not in seen:
            seen.add(entry["value"])
            rows.append((entry["value"], entry["type"], feed.name, entry["label"], entry["seen"]))
    if form == "txt":
        head = ["# Nigraan export. Review before blocking: public lists can be wrong.",
                "# Sources: " + ", ".join(sorted({r[2] for r in rows}))]
        return "\n".join(head + [r[0] for r in rows]) + "\n"
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["indicator", "type", "source", "meaning", "listed_on"])
    for values in rows:
        # a cell starting with = + - @ would run as a formula in Excel
        writer.writerow([f"'{v}" if str(v).startswith(("=", "+", "-", "@")) else v
                         for v in values])
    return out.getvalue()


def sources(store):
    def service(name, meaning, ready=True, setting=""):
        return {"name": name, "meaning": meaning, "ready": bool(ready), "setting": setting}
    return {"feeds": store.status(), "services": [
        service("Shodan InternetDB", "Open ports and known weaknesses of an IP"),
        service("CIRCL hashlookup", "Known software files and known bad files"),
        service("Domain registry (RDAP)", "How old a domain is and who registered it"),
        service("DNS", "Where a domain points right now"),
        service("VirusTotal", "Verdicts from many antivirus engines",
                config.VT_API_KEY, "VT_API_KEY"),
        service("AbuseIPDB", "Community abuse reports about IPs",
                config.ABUSEIPDB_KEY, "ABUSEIPDB_KEY"),
        service("MISP", "Your own threat intelligence server",
                config.MISP_URL and config.MISP_KEY, "MISP_URL and MISP_KEY"),
    ]}


LOCAL_NAMES = {"127.0.0.1", "localhost", "::1", "[::1]"}


def make_overview(store):
    """The summary only changes when the lists do, so work it out once."""
    cache, lock = {}, threading.Lock()

    def get():
        with lock:
            if cache.get("version") != store.version:
                cache.update(version=store.version, data=overview(store))
            return cache["data"]
    return get


def make_handler(store, investigator, local_only):
    summary = make_overview(store)
    store.on_change = summary
    threading.Thread(target=summary, daemon=True).start()
    one_export = threading.Lock()  # an export is large; build one at a time

    class Handler(BaseHTTPRequestHandler):
        timeout = 60  # a client that stops sending can't hold a thread forever

        def _url(self):
            try:
                return urlsplit(self.path)
            except ValueError:  # a garbled address is simply not found
                return urlsplit("/not-found")

        def _foreign_name(self):
            # stops a hostile website from reaching a local app by pointing
            # its own domain name at 127.0.0.1 ("DNS rebinding")
            name = self.headers.get("Host", "").lower()
            name = name.rsplit(":", 1)[0] if not name.endswith("]") else name
            return local_only and name not in LOCAL_NAMES

        def do_GET(self):
            if self._foreign_name():
                return self._json({"error": "Forbidden"}, 403)
            url = self._url()
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            if url.path in STATIC:
                name, content_type = STATIC[url.path]
                self._send(200, content_type, (config.WEB_DIR / name).read_bytes())
            elif url.path == "/api/overview":
                self._json({**summary(), "feeds": store.status()})
            elif url.path == "/api/feed":
                rows = list(filtered(store, query.get("feed", ""), query.get("kind", ""),
                                     query.get("q", "")))
                limit = query.get("limit", "50")
                usable = limit.isascii() and limit.isdigit() and len(limit) < 10
                limit = min(int(limit), 1000) if usable else 50
                self._json({"total": len(rows),
                            "rows": [row(store, k, e) for k, e in rows[:limit]]})
            elif url.path == "/api/history":
                self._json(recent_history())
            elif url.path == "/api/sources":
                self._json(sources(store))
            elif url.path == "/api/export":
                form = "txt" if query.get("format") == "txt" else "csv"
                kind = query.get("kind") if query.get("kind") in KINDS else ""
                if form == "txt" and not kind:
                    kind = "ip"
                with one_export:
                    body = export(store, form, kind).encode("utf-8")
                self._send(200, "text/plain; charset=utf-8" if form == "txt" else "text/csv",
                           body, filename=f"nigraan-{kind or 'all'}.{form}")
            else:
                self._json({"error": "Not found"}, 404)

        def do_POST(self):
            if self._url().path != "/api/check":
                return self._json({"error": "Not found"}, 404)
            # other websites can't add this header, so they can't spend your API quota
            if self.headers.get("X-Nigraan") != "1" or self._foreign_name():
                return self._json({"error": "Forbidden"}, 403)
            declared = self.headers.get("Content-Length", "")
            try:
                if not (declared.isascii() and declared.isdigit()):
                    raise ValueError("no usable length")
                length = min(int(declared), 4096)
                text = str(json.loads(self.rfile.read(length))["ioc"])[:2048]
            except (ValueError, KeyError, TypeError):
                return self._json({"error": "Bad request"}, 400)
            report = investigator.investigate(text)
            if report is None:
                return self._json({"error": why_not(text) + "."}, 400)
            save_history(report)
            self._json(report)

        def _json(self, data, status=200):
            self._send(status, "application/json", json.dumps(data).encode("utf-8"))

        def _send(self, status, content_type, body, filename=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass  # keep the terminal quiet

    return Handler


class Server(ThreadingHTTPServer):
    request_queue_size = 128  # the default of 5 resets connections when many arrive at once

    def handle_error(self, request, client_address):
        # a browser that leaves before the reply is finished is not an error
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


def create_server(store, investigator, host, port):
    handler = make_handler(store, investigator, local_only=host in LOCAL_NAMES)
    return Server((host, port), handler)
