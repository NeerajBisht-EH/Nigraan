"""Offline tests: no internet and no API keys needed.

    python -m unittest discover tests
"""
import contextlib
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine import config, feeds, lookups, scoring, server, siem  # noqa: E402
from engine.investigate import Investigator, recent_history, save_history  # noqa: E402
from engine.iocs import (defang, detect_type, is_internal, load_iocs, normalize,  # noqa: E402
                         parent_domains, refang, registered_domain, understand, why_not)


class Reply:
    """Stands in for a requests response."""

    def __init__(self, text="", data=None, status=200):
        self.text, self._data, self.status_code = text, data, status
        self.ok = status < 400

    def json(self):
        return self._data

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(response=self)


def sample_store(folder):
    store = feeds.FeedStore(cache_file=Path(folder) / "cache.json")
    lists = {
        "openphish": [feeds.item("http://login.bad-bank.test/verify", "url", 85, "Phishing page")],
        "phishingarmy": [feeds.item("evil-shop.test", "domain", 75, "Phishing domain")],
        "drop": [feeds.item("203.0.113.0/24", "cidr", 90, "Criminal network")],
        "blocklistde": [feeds.item("198.51.100.7", "ipv4", 65, "SSH attacker")],
        "cins": [feeds.item("198.51.100.7", "ipv4", 55, "Poor attack record")],
        "tor": [feeds.item("198.51.100.9", "ipv4", 30, "Tor exit node")],
        "kev": [feeds.item("CVE-2021-44228", "cve", 95, "Log4j: exploited")],
        "feodo": [feeds.item("https://github.com/x/payload.exe", "url", 90, "Malware")],
    }
    for key, items in lists.items():
        store._store(store.feeds[key], items, None, 1000.0)
    store._build_index()
    return store


class Indicators(unittest.TestCase):
    def test_types(self):
        cases = {"8.8.8.8": "ipv4", "999.1.1.1": "unknown", "Example.com": "domain",
                 "http://x.test/a": "url", "a" * 32: "md5", "a" * 40: "sha1", "a" * 64: "sha256",
                 "cve-2021-44228": "cve", "hello": "unknown", "1.2.3": "unknown"}
        for value, expected in cases.items():
            self.assertEqual(detect_type(value), expected, value)

    def test_refang_and_defang(self):
        self.assertEqual(refang(" hxxps://evil[.]test/a "), "https://evil.test/a")
        self.assertEqual(defang("https://evil.test/a.php", "url"), "hxxps://evil[.]test/a.php")
        self.assertEqual(defang("1.2.3.4", "ipv4"), "1[.]2[.]3[.]4")

    def test_control_characters_are_removed(self):
        self.assertEqual(refang("\x1b[2Jevil.test\x07"), "[2Jevil.test")

    def test_one_spelling_per_indicator(self):
        self.assertEqual(normalize("HTTP://Evil.TEST/", "url"), "http://evil.test")
        self.assertEqual(normalize("cve-2021-44228", "cve"), "CVE-2021-44228")

    def test_private_things_are_internal(self):
        for value in ["10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1"]:
            self.assertTrue(is_internal(value, "ipv4"), value)
        self.assertTrue(is_internal("http://192.168.0.5/admin", "url"))
        self.assertTrue(is_internal("printer.local", "domain"))
        self.assertTrue(is_internal("http://localhost/x", "url"))
        self.assertFalse(is_internal("8.8.8.8", "ipv4"))
        self.assertFalse(is_internal("example.com", "domain"))

    def test_registered_domain(self):
        self.assertEqual(registered_domain("a.b.example.com"), "example.com")
        self.assertEqual(registered_domain("shop.example.co.in"), "example.co.in")


class Scoring(unittest.TestCase):
    def found(self, status, score=None):
        return lookups.finding("x", status, "y", score)

    def test_agreement_adds_a_little(self):
        risk, verdict, flagged, answered = scoring.combine(
            [self.found("listed", 65), self.found("listed", 55), self.found("clean")])
        self.assertEqual((risk, verdict, flagged, answered), (70, "HIGH", 2, 3))

    def test_weak_signals_do_not_stack(self):
        self.assertEqual(scoring.combine([self.found("listed", 30), self.found("listed", 30)])[0], 30)

    def test_nothing_found_is_not_listed_and_no_answer_is_unknown(self):
        self.assertEqual(scoring.combine([self.found("clean")])[1], "NOT LISTED")
        self.assertEqual(scoring.combine([self.found("error")])[1], "UNKNOWN")


class Parsers(unittest.TestCase):
    def test_plain_ip_list_skips_junk(self):
        items = feeds.parse_blocklistde(Reply("1.2.3.4\n# comment\nnot-an-ip\n5.6.7.8\r\n"))
        self.assertEqual([i["value"] for i in items], ["1.2.3.4", "5.6.7.8"])

    def test_spamhaus_skips_the_metadata_line(self):
        text = '{"cidr":"203.0.113.0/24","sblid":"SBL1"}\n{"type":"metadata"}\n'
        self.assertEqual(len(feeds.parse_drop(Reply(text))), 1)

    def test_phishing_army(self):
        items = feeds.parse_phishingarmy(Reply("# head\nbad.test\namiprotected.it\n"))
        self.assertEqual([i["value"] for i in items], ["bad.test"])

    def test_threatfox(self):
        data = {"query_status": "ok", "data": [
            {"ioc": "203.0.113.5:443", "ioc_type": "ip:port", "confidence_level": 100,
             "malware_printable": "QakBot", "threat_type": "botnet_cc"},
            {"ioc": "junk", "ioc_type": "md5_hash"}]}
        items = feeds.parse_threatfox(Reply(data=data))
        self.assertEqual((items[0]["value"], items[0]["info"]["port"], len(items)),
                         ("203.0.113.5", "443", 1))

    def test_urlhaus(self):
        rows = {"urls": [{"url": "http://bad.test/a.exe", "url_status": "online",
                          "date_added": "2026-12-01 10:00:00 UTC", "tags": ["exe"]}]}
        found = feeds.parse_urlhaus(Reply(data=rows))[0]
        self.assertEqual((found["score"], found["seen"]), (90, "2026-12-01"))

    def test_failed_download_keeps_the_last_list(self):
        with tempfile.TemporaryDirectory() as folder:
            store = sample_store(folder)
            store._store(store.feeds["drop"], None, "Timed out", 2000.0)
            self.assertEqual(len(store.state["drop"]["items"]), 1)
            self.assertEqual(store.state["drop"]["error"], "Timed out")

    def test_dshield_asks_again_with_a_date_when_the_plain_url_is_empty(self):
        feed = next(f for f in feeds.FEEDS if f.key == "dshield")
        row = {"ip": "203.0.113.9", "attacks": 40, "count": 60,
               "firstseen": "2026-12-01", "lastseen": "2026-12-23"}
        asked = []

        def fake_get(url, **kwargs):
            asked.append(url)
            return Reply(data=[row] if "/100/" in url else [])

        with mock.patch.object(feeds.requests, "get", side_effect=fake_get):
            items = feeds.download(feed)
        self.assertEqual([i["value"] for i in items], ["203.0.113.9"])
        self.assertEqual(len(asked), 2)  # the plain address, then a dated one
        self.assertIn("/100/", asked[1])

    def test_dshield_still_reports_failure_when_every_try_is_empty(self):
        feed = next(f for f in feeds.FEEDS if f.key == "dshield")
        asked = []

        def fake_get(url, **kwargs):
            asked.append(url)
            return Reply(data=[])

        with mock.patch.object(feeds.requests, "get", side_effect=fake_get):
            with self.assertRaisesRegex(ValueError, "empty list"):
                feeds.download(feed)
        self.assertEqual(len(asked), 3)  # plain, today, yesterday


class Matching(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.store = sample_store(cls.folder.name)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def risk(self, value, kind):
        return scoring.combine(lookups.feed_findings(self.store, value, kind))[0]

    def test_exact_network_and_agreement(self):
        self.assertEqual(self.risk("203.0.113.99", "ipv4"), 90)  # inside the network
        self.assertEqual(self.risk("198.51.100.7", "ipv4"), 70)  # two lists agree
        self.assertEqual(self.risk("198.51.100.9", "ipv4"), 30)  # Tor alone is weak
        self.assertEqual(self.risk("192.0.2.1", "ipv4"), 0)

    def test_links_on_listed_sites(self):
        self.assertEqual(self.risk("http://evil-shop.test/pay", "url"), 75)  # bad domain
        self.assertEqual(self.risk("http://login.bad-bank.test/other", "url"), 60)
        self.assertEqual(self.risk("login.bad-bank.test", "domain"), 85)

    def test_dns_only_blames_lists_of_servers(self):
        def points_to(ip):
            answer = [(None, None, None, None, (ip, 0))]
            with mock.patch.object(lookups.socket, "getaddrinfo", return_value=answer):
                return lookups.dns("some.test", self.store)
        self.assertEqual(points_to("203.0.113.9")["score"], 50)  # criminal network
        attacker = points_to("198.51.100.7")  # an SSH attacker's address
        self.assertEqual((attacker["status"], attacker["score"]), ("info", None))

    def test_shared_sites_are_not_blamed(self):
        self.assertEqual(self.risk("github.com", "domain"), 0)
        self.assertEqual(self.risk("https://github.com/someone/else", "url"), 0)
        self.assertEqual(self.risk("https://github.com/x/payload.exe", "url"), 90)

    def test_brands(self):
        self.assertEqual(server.brands_in("http://secure-paypal.login.test/x"), {"PayPal"})
        self.assertEqual(server.brands_in("att-billing.test"), {"AT&T"})
        self.assertEqual(server.brands_in("attention.test"), set())
        self.assertEqual(server.brands_in("https://shop.sites.google.com"), set())


    def test_names_under_a_listed_domain(self):
        self.assertEqual(self.risk("secure-login.evil-shop.test", "domain"), 75)
        self.assertEqual(self.risk("http://a.b.evil-shop.test/x", "url"), 75)
        self.assertEqual(self.risk("not-evil-shop.test", "domain"), 0)
        self.assertEqual(parent_domains("a.b.example.co.in"),
                         ["b.example.co.in", "example.co.in"])
        self.assertEqual(parent_domains("page.web.app"), [])  # a platform is nobody's fault

    def test_other_spellings_of_a_listed_link(self):
        for link in ("https://login.bad-bank.test/verify", "http://login.bad-bank.test/verify/"):
            self.assertEqual(self.risk(link, "url"), 85, link)


class PastedText(unittest.TestCase):
    def test_the_way_indicators_turn_up_in_logs_and_mails(self):
        cases = {
            "8.8.8.8:443": ("8.8.8.8", "ipv4"),
            "Example.com.": ("example.com", "domain"),
            "example[.]com:8080": ("example.com", "domain"),
            "example.com/": ("example.com", "domain"),
            "www.example.com/a?b=1": ("http://www.example.com/a?b=1", "url"),
            "example.com:443/login": ("https://example.com/login", "url"),
            "http://example.com.:80/a": ("http://example.com/a", "url"),
            "\u0430pple.com": ("xn--pple-43d.com", "domain"),  # the first letter is Cyrillic
            "http://134744072/": ("http://8.8.8.8", "url"),  # all three are 8.8.8.8
            "http://0x08080808/x": ("http://8.8.8.8/x", "url"),
            "http://010.010.010.010/": ("http://8.8.8.8", "url"),
        }
        for text, expected in cases.items():
            self.assertEqual(understand(text), expected, text)

    def test_what_is_refused_and_why(self):
        for text in ("hello", "999.1.1.1", "8.8.2056", "C:\\temp", "../../etc/passwd"):
            self.assertEqual(understand(text)[1], "unknown", text)
        for text, clue in (("2001:4860:4860::8888", "IPv6"), ("10.0.0.0/8", "range"),
                           ("someone@example.com", "email")):
            self.assertEqual(understand(text)[1], "unknown", text)
            self.assertIn(clue, why_not(text))

    def test_scan_files_from_windows_and_old_editors(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "list.txt"
            path.write_bytes("8.8.8.8\r\nexample.com\r\n".encode("utf-16"))
            self.assertEqual(load_iocs(path), ["8.8.8.8", "example.com"])
            path.write_bytes(b"# caf\xe9\n8.8.8.8:53\n8.8.8.8\n")
            self.assertEqual(load_iocs(path), ["8.8.8.8:53"])


class BadSettingsAndFiles(unittest.TestCase):
    def test_mistyped_number_falls_back_to_the_default(self):
        with mock.patch.dict(os.environ, {"HTTP_TIMEOUT": "ten"}), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(config._number("HTTP_TIMEOUT", 10, 0.1, 600), 10.0)

    def test_damaged_or_leftover_cache_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder) / "cache.json"
            for text in ("garbage", "[]", '{"kev": 5}', '{"kev": {"items": "x"}}'):
                cache.write_text(text)
                self.assertEqual(feeds.FeedStore(cache).state["kev"]["items"], [], text)
            entry = {**feeds.item("example.org", "domain", 90, "Old entry"), "added": 1}
            cache.write_text(json.dumps({"threatfox": {"items": [entry], "updated": 1}}))
            with mock.patch.object(config, "ABUSECH_AUTH_KEY", ""):
                self.assertEqual(feeds.FeedStore(cache).exact("example.org"), [])
            with mock.patch.object(config, "ABUSECH_AUTH_KEY", "a-key"):
                self.assertEqual(len(feeds.FeedStore(cache).exact("example.org")), 1)


class Services(unittest.TestCase):
    """Each outside service, with a faked answer shaped like the real one."""

    def ask(self, lookup, data=None, status=200):
        with mock.patch.object(lookups, "get", return_value=Reply(data=data, status=status)):
            return lookup()

    def test_internetdb(self):
        found = self.ask(lambda: lookups.internetdb("1.1.1.1"),
                         {"ports": [443], "vulns": [], "tags": ["c2"], "hostnames": []})
        self.assertEqual((found["status"], found["score"]), ("listed", 80))
        self.assertEqual(self.ask(lambda: lookups.internetdb("1.1.1.1"), status=404)["status"],
                         "unknown")

    def test_hashlookup(self):
        bad = self.ask(lambda: lookups.hashlookup("a" * 32, "md5"),
                       {"FileName": "x.exe", "KnownMalicious": "malshare.com"})
        good = self.ask(lambda: lookups.hashlookup("a" * 32, "md5"), {"FileName": "ls"})
        self.assertEqual((bad["score"], good["score"], good["status"]), (85, None, "info"))

    def test_new_domains_are_suspicious_but_free_hosting_age_is_ignored(self):
        fresh = {"events": [{"eventAction": "registration", "eventDate": "2999-01-01T00:00:00Z"}]}
        with mock.patch.object(lookups, "rdap_server", return_value="https://rdap.test"):
            self.assertEqual(self.ask(lambda: lookups.domain_age("new.test"), fresh)["score"], 50)
        with mock.patch.object(lookups, "get", side_effect=AssertionError("looked up")):
            self.assertEqual(lookups.domain_age("page.vercel.app")["status"], "unknown")

    def test_virustotal_and_abuseipdb(self):
        report = {"data": {"id": "x", "attributes": {
            "last_analysis_stats": {"malicious": 20, "harmless": 50}, "reputation": -10}}}
        with mock.patch.object(config, "VT_RATE_LIMIT_SLEEP", 0):
            found = self.ask(lambda: lookups.VirusTotal().check("8.8.8.8", "ipv4"), report)
        self.assertEqual((found["status"], found["score"]), ("listed", 85))
        found = self.ask(lambda: lookups.abuseipdb("8.8.8.8"),
                         {"data": {"abuseConfidenceScore": 0, "totalReports": 3}})
        self.assertEqual((found["status"], found["score"]), ("clean", None))

    def test_siem_export_format(self):
        report = {"ioc": "x", "findings": [{"source": "s", "details": {"a": ["b"]}}]}
        with mock.patch.multiple(config, ES_URL="http://es.test:9200", ES_USER="", ES_PASS=""), \
                mock.patch.object(requests, "post",
                                  return_value=Reply(data={"errors": False})) as post:
            ok, _ = siem.push_elastic([report])
        lines = post.call_args.kwargs["data"].decode().strip().split("\n")
        self.assertTrue(ok)
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[1])["findings"][0]["details"], '{"a": ["b"]}')


class SiemSending(unittest.TestCase):
    """A small local server stands in for Elasticsearch and a webhook."""

    @classmethod
    def setUpClass(cls):
        cls.received = received = []

        class StandIn(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                received.append((self.path, self.headers["Content-Type"], body))
                self.send_response(500 if "broken" in self.path else 200)
                self.end_headers()
                self.wfile.write(b'{"errors": false}')

            def log_message(self, *args):
                pass

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.report = {"ioc": "x", "findings": [{"source": "s", "details": {}}]}

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_elasticsearch_bulk_arrives(self):
        with mock.patch.multiple(config, ES_URL=self.base, ES_USER="", ES_PASS=""):
            ok, message = siem.push_elastic([self.report])
        self.assertTrue(ok, message)
        path, kind, body = self.received[-1]
        self.assertEqual((path, kind), ("/_bulk?refresh=true", "application/x-ndjson"))
        self.assertEqual(json.loads(body.splitlines()[1])["ioc"], "x")

    def test_webhook_arrives_and_failure_hides_the_address(self):
        with mock.patch.object(config, "WEBHOOK_URL", self.base + "/hook"):
            self.assertTrue(siem.push_webhook([self.report])[0])
        self.assertEqual(json.loads(self.received[-1][2])["event_count"], 1)
        with mock.patch.object(config, "WEBHOOK_URL", self.base + "/broken/SECRET"):
            ok, message = siem.push_webhook([self.report])
        self.assertFalse(ok)
        self.assertNotIn("SECRET", message)


class Privacy(unittest.TestCase):
    def test_internal_addresses_are_never_sent(self):
        with tempfile.TemporaryDirectory() as folder:
            investigator = Investigator(sample_store(folder))
            with mock.patch.object(investigator, "plan", side_effect=AssertionError("sent!")):
                report = investigator.investigate("192[.]168[.]1[.]1")
        self.assertEqual((report["verdict"], report["risk_score"]), ("INTERNAL", 0))

    def test_errors_never_leak_keys_or_urls(self):
        def boom():
            raise requests.HTTPError("https://host/?key=SECRET", response=Reply(status=401))
        found = lookups.safely("X", boom)
        self.assertEqual(found["summary"], "401: check your API key")

    def test_one_broken_source_does_not_stop_the_rest(self):
        with tempfile.TemporaryDirectory() as folder:
            store = sample_store(folder)
            # any public address will do: the outside lookup is faked, nothing is sent
            store._store(store.feeds["cins"], [feeds.item("93.184.216.34", "ipv4", 80, "x")],
                         None, 1001.0)
            store._build_index()
            with mock.patch.object(lookups, "internetdb", side_effect=requests.Timeout()), \
                    mock.patch.multiple(config, VT_API_KEY="", ABUSEIPDB_KEY="", MISP_URL=""):
                report = Investigator(store).investigate("93.184.216.34")
        self.assertEqual(report["verdict"], "HIGH")
        self.assertIn("error", [f["status"] for f in report["findings"]])


class History(unittest.TestCase):
    def test_newest_first_without_repeats(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "h.jsonl"
            for ioc, risk in [("a", 1), ("b", 2), ("a", 3)]:
                save_history({"ioc": ioc, "risk_score": risk}, path)
            path.write_text(path.read_text() + "broken line\n")
            self.assertEqual([(r["ioc"], r["risk_score"]) for r in recent_history(path=path)],
                             [("a", 3), ("b", 2)])


class WebApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.patch = mock.patch.object(config, "DATA_DIR", Path(cls.folder.name))
        cls.patch.start()
        store = sample_store(cls.folder.name)
        store._store(store.feeds["blocklistde"],
                     [feeds.item("198.51.100.7", "ipv4", 65, '=HYPERLINK("x")')], None, 1001.0)
        store._build_index()
        cls.httpd = server.create_server(store, Investigator(store), "127.0.0.1", 0)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.patch.stop()
        cls.folder.cleanup()

    def check(self, ioc, header=True):
        return requests.post(f"{self.base}/api/check", json={"ioc": ioc}, timeout=10,
                             headers={"X-Nigraan": "1"} if header else {})

    def test_pages_and_files(self):
        for path in server.STATIC:
            self.assertEqual(requests.get(self.base + path, timeout=10).status_code, 200, path)
        self.assertEqual(requests.get(self.base + "/../.env", timeout=10).status_code, 404)
        self.assertEqual(requests.get(self.base + "/engine/config.py", timeout=10).status_code, 404)

    def test_check(self):
        self.assertEqual(self.check("CVE-2021-44228").json()["verdict"], "HIGH")
        self.assertEqual(self.check("not an indicator").status_code, 400)
        self.assertEqual(self.check("CVE-2021-44228", header=False).status_code, 403)

    def test_other_host_names_are_refused_when_local(self):
        def ask(name):
            return requests.get(self.base + "/api/history", headers={"Host": name}, timeout=10)
        self.assertEqual(ask("evil.example:8050").status_code, 403)
        for name in ("localhost:8050", "127.0.0.1", "[::1]:8050"):
            self.assertEqual(ask(name).status_code, 200, name)

    def test_garbled_requests_get_an_answer(self):
        def first_line(request):
            port = self.httpd.server_address[1]
            with socket.create_connection(("127.0.0.1", port), 5) as sock:
                sock.sendall(request.encode("latin-1"))
                return sock.recv(200).split(b"\r\n")[0]

        head = "Host: 127.0.0.1\r\nConnection: close\r\n"
        self.assertIn(b"200", first_line(f"GET /api/feed?limit=%C2%B2 HTTP/1.1\r\n{head}\r\n"))
        self.assertIn(b"404", first_line(f"GET http://[ HTTP/1.1\r\n{head}\r\n"))
        self.assertIn(b"400", first_line(f"POST /api/check HTTP/1.1\r\n{head}X-Nigraan: 1\r\n"
                                         "Content-Length: -1\r\n\r\n"))

    def test_browser_leaving_early_is_silent(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            for error in (BrokenPipeError(), ValueError("real problem")):
                try:
                    raise error
                except Exception:
                    self.httpd.handle_error(None, ("127.0.0.1", 1))
        self.assertNotIn("BrokenPipeError", errors.getvalue())
        self.assertIn("real problem", errors.getvalue())

    def test_overview_search_and_history(self):
        overview = requests.get(self.base + "/api/overview", timeout=10).json()
        self.assertGreaterEqual(overview["total"], 7)
        rows = requests.get(self.base + "/api/feed?q=evil-shop[.]test", timeout=10).json()
        self.assertEqual(rows["total"], 1)
        self.check("CVE-2021-44228")
        history = requests.get(self.base + "/api/history", timeout=10).json()
        self.assertEqual(history[0]["ioc"], "CVE-2021-44228")

    def test_exports(self):
        text = requests.get(self.base + "/api/export?format=txt&kind=ip", timeout=10).text
        self.assertIn("203.0.113.0/24", text)
        self.assertNotIn("198.51.100.9", text)  # Tor is never put on a blocklist
        sheet = requests.get(self.base + "/api/export?format=csv", timeout=10).text
        self.assertIn("\"'=HYPERLINK", sheet)  # cannot run as a spreadsheet formula


if __name__ == "__main__":
    unittest.main()
