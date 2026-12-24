"""End-to-end tests of the web app in a real browser, against real live data.

    pip install playwright axe-playwright-python
    playwright install chromium firefox
    python tests/e2e_web.py                          # Chromium
    NIGRAAN_BROWSER=firefox python tests/e2e_web.py  # Firefox

The test starts its own Nigraan on a spare port with a temporary data folder, and
switches your API keys off.
"""
import concurrent.futures
import csv
import ctypes
import io
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import requests
from axe_playwright_python.sync_playwright import Axe
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
BROWSER = os.environ.get("NIGRAAN_BROWSER", "chromium")
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
VIEWS = ["overview", "investigate", "feeds", "sources"]
WIDTHS = [320, 360, 390, 768, 1024, 1366, 1920]
NO_KEYS = {name: "" for name in ("VT_API_KEY", "ABUSEIPDB_KEY", "ABUSECH_AUTH_KEY",
                                 "MISP_URL", "MISP_KEY", "ES_URL", "WEBHOOK_URL")}
expect.set_options(timeout=20000)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def child_setup():
    """Ctrl+C works in the child, and the child never outlives the test run."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


class App:
    """A private Nigraan web server."""

    def __init__(self, folder, port=None):
        self.folder, self.port = folder, port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.log = Path(folder) / f"server-{self.port}.log"
        self.process = None

    def start(self):
        env = {**os.environ, **NO_KEYS, "NIGRAAN_DATA": str(self.folder), "PYTHONUNBUFFERED": "1"}
        with open(self.log, "a") as log:
            self.process = subprocess.Popen(
                [sys.executable, str(ROOT / "nigraan.py"), "web", "--port", str(self.port)],
                env=env, cwd=self.folder, stdout=log, stderr=subprocess.STDOUT,
                preexec_fn=child_setup)
        end = time.time() + 90
        while time.time() < end:
            try:
                data = requests.get(self.base + "/api/overview", timeout=10).json()
                if data["online"] >= 8 and data["newest"]:
                    return self
            except requests.RequestException:
                pass
            time.sleep(0.5)
        raise RuntimeError("server did not come up:\n" + self.log.read_text())

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()


APP = PLAYWRIGHT = ENGINE = WORK = None


def setUpModule():
    global APP, PLAYWRIGHT, ENGINE, WORK
    WORK = Path(tempfile.mkdtemp(prefix="nigraan-web-"))
    seed = os.environ.get("NIGRAAN_E2E_CACHE")
    for name in ("feeds_cache.json", "rdap_servers.json"):
        if seed and (Path(seed) / name).exists():
            shutil.copy(Path(seed) / name, WORK / name)
    APP = App(WORK).start()
    PLAYWRIGHT = sync_playwright().start()
    ENGINE = getattr(PLAYWRIGHT, BROWSER).launch()


def tearDownModule():
    ENGINE.close()
    PLAYWRIGHT.stop()
    APP.stop()
    shutil.rmtree(WORK, ignore_errors=True)


def listed(key, kind):
    """A value that really is on one of the downloaded lists right now."""
    cache = json.loads((WORK / "feeds_cache.json").read_text())
    return next(i["value"] for i in cache[key]["items"] if i["type"] == kind)


class Browser(unittest.TestCase):
    viewport = {"width": 1280, "height": 900}
    allowed = ()  # console messages a test expects, as regular expressions

    def setUp(self):
        self.context = ENGINE.new_context(viewport=self.viewport, accept_downloads=True)
        self.context.add_init_script(
            "document.addEventListener('securitypolicyviolation', e => "
            "console.error('CSP blocked ' + e.violatedDirective + ' ' + e.blockedURI))")
        self.page = self.context.new_page()
        self.problems, self.dialogs = [], []
        self.page.on("pageerror", lambda e: self.problems.append(f"page error: {e}"))
        self.page.on("console", lambda m: m.type in ("error", "warning")
                     and self.problems.append(f"console {m.type}: {m.text}"))
        self.page.on("dialog", lambda d: (self.dialogs.append(d.message), d.dismiss()))

    def tearDown(self):
        self.context.close()
        unexpected = [p for p in self.problems
                      if not any(re.search(a, p) for a in self.allowed)]
        self.assertEqual(unexpected, [], "the browser reported problems")
        self.assertEqual(self.dialogs, [])

    # helpers
    def open(self, view="overview", base=None):
        self.page.goto(f"{base or APP.base}/#{view}")
        ready = {"overview": "#newest button.entry", "investigate": "#history li",
                 "feeds": "#rows tr", "sources": "#feed-cards .source"}[view]
        expect(self.page.locator(ready).first).to_be_visible()

    def check(self, value):
        box = self.page.locator(".view:not([hidden]) input[name=ioc]")
        if not box.count():  # this view has no search box
            self.page.evaluate("location.hash = 'investigate'")
        box.fill(value)
        box.press("Enter")
        expect(self.page.locator("#result .verdict, #result .empty h2:has-text('Could not')")
               .first).to_be_visible(timeout=40000)

    def verdict(self):
        return self.page.locator("#result .verdict .badge").inner_text()

    def overflow(self):
        """Elements sticking out to the right of the screen (not inside a scroller)."""
        return self.page.evaluate("""() => {
          const wide = document.documentElement.clientWidth, out = [];
          const scrolls = el => { for (; el && el !== document.body; el = el.parentElement) {
            const o = getComputedStyle(el).overflowX; if (o !== 'visible') return true; }
            return false; };
          for (const el of document.querySelectorAll('body *')) {
            const box = el.getBoundingClientRect();
            if (box.width && box.right > wide + 1 && !scrolls(el.parentElement))
              out.push(el.tagName + '.' + el.className + ' ' + Math.round(box.right));
          }
          if (document.documentElement.scrollWidth > wide) out.push('page scrolls sideways');
          return out.slice(0, 5);
        }""")


class Navigation(Browser):
    def test_each_view_opens_from_its_own_link(self):
        for view in VIEWS:
            self.page.goto("about:blank")
            self.open(view)
            shown = [v for v in VIEWS if self.page.locator(f"#view-{v}").is_visible()]
            self.assertEqual(shown, [view])
            expect(self.page.locator("nav a[aria-current=page]")).to_have_attribute(
                "data-view", view)

    def test_menu_back_and_forward(self):
        self.open()
        for view in VIEWS[1:]:
            self.page.click(f"nav a[data-view={view}]")
            expect(self.page.locator(f"#view-{view}")).to_be_visible()
        self.page.go_back()
        expect(self.page.locator("#view-feeds")).to_be_visible()
        self.page.go_back()
        expect(self.page.locator("#view-investigate")).to_be_visible()
        self.page.go_forward()
        expect(self.page.locator("#view-feeds")).to_be_visible()

    def test_unknown_address_shows_overview(self):
        self.page.goto(APP.base + "/#nonsense")
        expect(self.page.locator("#view-overview")).to_be_visible()

    def test_reload_keeps_the_view(self):
        self.open("sources")
        self.page.reload()
        expect(self.page.locator("#view-sources")).to_be_visible()


class Overview(Browser):
    def test_numbers_match_the_server(self):
        self.open()
        data = requests.get(APP.base + "/api/overview").json()
        shown = [int(t.replace(",", "")) for t in self.page.locator("#stats .stat b").all_inner_texts()]
        kinds = data["by_type"]
        self.assertEqual(shown, [data["total"], kinds.get("domain", 0) + kinds.get("url", 0),
                                 kinds.get("ipv4", 0) + kinds.get("cidr", 0), kinds.get("cve", 0)])
        self.assertEqual(self.page.locator("#newest li").count(), len(data["newest"]))
        self.assertEqual(self.page.locator("#flaws .flaw").count(), 6)
        self.assertGreaterEqual(self.page.locator("#brands li").count(), 5)
        self.assertGreaterEqual(self.page.locator("#legend li").count(), 4)
        expect(self.page.locator("#live")).to_have_class(re.compile(r"\bon\b"))
        expect(self.page.locator("#live-text")).to_contain_text(str(data["online"]))

    def test_newest_entry_opens_its_report(self):
        self.open()
        entry = self.page.locator("#newest button.entry").first
        shown = entry.locator(".ioc").inner_text()
        entry.click()
        expect(self.page.locator("#result .verdict h2")).to_be_visible(timeout=40000)
        expect(self.page.locator("#result .verdict h2")).to_have_text(shown)
        self.assertIn(self.verdict(), ("HIGH", "MEDIUM"))

    def test_flaw_card_opens_its_report(self):
        self.open()
        name = self.page.locator("#flaws .flaw b").first.inner_text()
        self.page.locator("#flaws .flaw").first.click()
        expect(self.page.locator("#result .verdict h2")).to_have_text(name, timeout=40000)
        self.assertEqual(self.verdict(), "HIGH")

    def test_every_example_button_works(self):
        self.open()
        labels = self.page.locator("#view-overview [data-examples] button").all_inner_texts()
        self.assertEqual(labels, ["EICAR test file", "Log4Shell", "A live phishing link",
                                  "Google DNS"])
        expected = [("HIGH",), ("HIGH",), ("HIGH", "MEDIUM"), ("NOT LISTED",)]
        for index, verdicts in enumerate(expected):
            self.page.goto("about:blank")
            self.open()
            self.page.locator("#view-overview [data-examples] button").nth(index).click()
            expect(self.page.locator("#result .verdict")).to_be_visible(timeout=40000)
            self.assertIn(self.verdict(), verdicts, labels[index])


class Investigate(Browser):
    def test_known_answers(self):
        self.open("investigate")
        cases = [(EICAR_MD5, "HIGH"), ("CVE-2021-44228", "HIGH"), ("8.8.8.8", "NOT LISTED"),
                 ("192.168.1.10", "INTERNAL"), (listed("openphish", "url"), ("HIGH", "MEDIUM")),
                 (listed("blocklistde", "ipv4"), ("HIGH", "MEDIUM"))]
        for value, expected in cases:
            self.check(value)
            self.assertIn(self.verdict(), expected, value)
            self.assertGreaterEqual(self.page.locator("#result .finding").count(), 1)
            score = int(self.page.locator("#result .gauge .number").text_content())
            self.assertTrue(0 <= score <= 100)

    def test_address_is_shown_unclickable(self):
        self.open("investigate")
        self.check("http://example.com/login.php")
        expect(self.page.locator("#view-investigate input[name=ioc]")).to_have_value(
            "hxxp://example[.]com/login.php")
        self.assertEqual(self.page.locator("#result a[href*='example.com/login']").count(), 0)

    def test_button_works_as_well_as_enter(self):
        self.open("investigate")
        self.page.fill("#view-investigate input[name=ioc]", "CVE-2021-44228")
        self.page.click("#view-investigate .ask button")
        expect(self.page.locator("#result .verdict")).to_be_visible(timeout=40000)

    def test_junk_gets_a_message(self):
        self.allowed = (r"400",)
        self.open("investigate")
        self.check("hello world")
        expect(self.page.locator("#result .empty h2")).to_have_text("Could not check that")
        expect(self.page.locator("#result .empty p")).to_contain_text("not")

    def test_empty_box_does_nothing(self):
        self.open("investigate")
        sent = []
        self.page.on("request", lambda r: "/api/check" in r.url and sent.append(r))
        self.page.locator("#view-investigate input[name=ioc]").press("Enter")
        self.page.fill("#view-investigate input[name=ioc]", "   ")
        self.page.click("#view-investigate .ask button")
        self.page.wait_for_timeout(600)
        self.assertEqual(sent, [])
        expect(self.page.locator("#result .empty h2")).to_have_text("Nothing under the glass yet")

    def test_pressing_twice_sends_one_request(self):
        self.open("investigate")
        sent = []
        self.page.on("request", lambda r: "/api/check" in r.url and sent.append(r))
        self.page.fill("#view-investigate input[name=ioc]", "8.8.4.4")
        self.page.evaluate("""() => { const f = document.querySelector('#view-investigate form');
                              f.requestSubmit(); f.requestSubmit(); f.requestSubmit(); }""")
        expect(self.page.locator("#result .verdict")).to_be_visible(timeout=40000)
        self.assertEqual(len(sent), 1)

    def test_recent_checks_fill_and_reopen(self):
        self.open("investigate")
        self.check("CVE-2017-0144")
        self.check("1.1.1.1")
        expect(self.page.locator("#history .ioc").first).to_have_text("1[.]1[.]1[.]1")
        self.page.locator("#history button", has_text="CVE-2017-0144").click()
        expect(self.page.locator("#result .verdict h2")).to_have_text("CVE-2017-0144")

    def test_copy_report(self):
        if BROWSER == "chromium":
            self.context.grant_permissions(["clipboard-read", "clipboard-write"])
        self.open("investigate")
        self.check("CVE-2021-44228")
        self.page.click("#result >> text=Copy report")
        expect(self.page.locator("#toast")).to_contain_text("copied")
        if BROWSER == "chromium":
            text = self.page.evaluate("navigator.clipboard.readText()")
            for part in ("Indicator: CVE-2021-44228", "Verdict: HIGH", "Evidence:", "CISA KEV"):
                self.assertIn(part, text)

    def test_download_json(self):
        self.open("investigate")
        self.check("8.8.8.8")
        with self.page.expect_download() as info:
            self.page.click("#result >> text=Download JSON")
        self.assertEqual(info.value.suggested_filename, "nigraan-ipv4-report.json")
        report = json.loads(Path(info.value.path()).read_text())
        self.assertEqual((report["ioc"], report["verdict"]), ("8.8.8.8", "NOT LISTED"))

    def test_hostile_input_is_shown_as_text(self):
        self.open("investigate")
        self.check('http://example.com/"><img/src=x/onerror=alert(1)>')
        self.page.wait_for_timeout(500)
        self.assertEqual(self.page.locator("#result img, #history img, #result script").count(), 0)
        expect(self.page.locator("#result .verdict h2")).to_contain_text("onerror")

    def test_very_long_link_stays_inside_the_screen(self):
        self.page.set_viewport_size({"width": 390, "height": 800})
        self.open("investigate")
        self.check("http://example.com/" + "a" * 1500)
        self.assertEqual(self.overflow(), [])


class Feeds(Browser):
    def rows(self):
        return self.page.evaluate("""() => [...document.querySelectorAll('#rows tr')].map(
            tr => [...tr.querySelectorAll('td')].map(td => td.innerText.trim()))""")

    def wait_total(self, previous):
        expect(self.page.locator("#feed-count")).not_to_have_text(previous)

    def click_kind(self, kind):
        before = self.page.locator("#feed-count").inner_text()
        self.page.click(f"#kind button[data-kind='{kind}']")
        self.wait_total(before)

    def test_type_buttons(self):
        self.open("feeds")
        expect(self.page.locator("#rows tr")).to_have_count(50)
        patterns = {"ip": r"^\d+(\[\.\]\d+){3}(/\d+)?$", "domain": r"^[^/ ]+\[\.\][^/ ]+$",
                    "url": r"^hxxps?://", "cve": r"^CVE-\d{4}-\d+$"}
        for kind, pattern in patterns.items():
            self.click_kind(kind)
            for row in self.rows():
                self.assertRegex(row[1], pattern, kind)
            expect(self.page.locator(f"#kind button[data-kind='{kind}']")).to_have_class("on")
        self.click_kind("hash")
        expect(self.page.locator("#rows td")).to_contain_text("abuse.ch key")

    def test_source_menu(self):
        self.open("feeds")
        options = self.page.locator("#source option").all_inner_texts()[1:]
        self.assertEqual(len(options), 10)
        for name in options:
            before = self.page.locator("#feed-count").inner_text()
            self.page.select_option("#source", label=name)
            self.wait_total(before)
            self.assertEqual({row[0] for row in self.rows()}, {name})

    def test_search_and_fast_typing(self):
        self.open("feeds")
        before = self.page.locator("#feed-count").inner_text()
        self.page.locator("#search").press_sequentially("paypal", delay=40)
        self.wait_total(before)
        self.page.wait_for_timeout(800)
        rows = self.rows()
        self.assertGreater(len(rows), 0)
        for row in rows:
            self.assertIn("paypal", (row[1] + row[2]).lower().replace("[.]", "."))
        self.page.fill("#search", "zzzz-no-such-entry")
        expect(self.page.locator("#rows tr")).to_have_count(1)
        expect(self.page.locator("#rows td")).to_have_text("Nothing matches.")

    def test_search_accepts_defanged_text(self):
        self.open("feeds")
        value = listed("blocklistde", "ipv4")
        self.page.fill("#search", value.replace(".", "[.]"))
        expect(self.page.locator("#rows td.ioc").first).to_have_text(value.replace(".", "[.]"))

    def test_show_more(self):
        self.open("feeds")
        self.page.click("#more")
        expect(self.page.locator("#rows tr")).to_have_count(150)

    def test_check_button_on_a_row(self):
        self.open("feeds")
        self.click_kind("cve")
        name = self.rows()[0][1]
        self.page.locator("#rows button", has_text="Check").first.click()
        expect(self.page.locator("#result .verdict h2")).to_have_text(name, timeout=40000)
        expect(self.page.locator("#view-investigate")).to_be_visible()

    def test_exports_download(self):
        self.open("feeds")
        saved = {}
        for label in ("IP blocklist", "Domain blocklist", "CSV"):
            with self.page.expect_download() as info:
                self.page.click(f".exports >> text={label}")
            saved[label] = (info.value.suggested_filename, Path(info.value.path()).read_text())
        name, text = saved["IP blocklist"]
        self.assertEqual(name, "nigraan-ip.txt")
        values = [v for v in text.splitlines() if not v.startswith("#")]
        self.assertGreater(len(values), 10000)
        for value in values[:2000]:
            ipaddress.ip_network(value)
        self.assertEqual(saved["Domain blocklist"][0], "nigraan-domain.txt")
        rows = list(csv.reader(io.StringIO(saved["CSV"][1])))
        self.assertEqual(saved["CSV"][0], "nigraan-all.csv")
        self.assertGreater(len(rows), 100000)


class Sources(Browser):
    def test_status_cards(self):
        self.open("sources")
        states = self.page.locator("#feed-cards .state-pill").all_inner_texts()
        self.assertEqual((states.count("Live"), states.count("Needs free key"), len(states)),
                         (10, 2, 12))
        services = self.page.locator("#service-cards .source").all_inner_texts()
        self.assertEqual(len(services), 7)
        self.assertIn("Off", next(s for s in services if "VirusTotal" in s))
        for link in self.page.locator("#feed-cards a").all():
            self.assertTrue(link.get_attribute("href").startswith("https://"))
            self.assertIn("noopener", link.get_attribute("rel"))


class Layout(Browser):
    def test_no_sideways_scrolling_on_any_screen(self):
        bad = {}
        for width in WIDTHS:
            self.page.set_viewport_size({"width": width, "height": 850})
            for view in VIEWS:
                self.page.goto("about:blank")
                self.open(view)
                self.page.wait_for_timeout(600)  # entry animation
                if self.overflow():
                    bad[f"{view} at {width}px"] = self.overflow()
            self.check("CVE-2021-44228")
            self.page.wait_for_timeout(600)
            if self.overflow():
                bad[f"report at {width}px"] = self.overflow()
        self.assertEqual(bad, {})

    def test_menu_is_usable_on_a_phone(self):
        self.page.set_viewport_size({"width": 320, "height": 700})
        self.open()
        for view in VIEWS:
            link = self.page.locator(f"nav a[data-view={view}]")
            link.click()
            box = link.bounding_box()
            self.assertGreaterEqual(box["height"], 24, view)
            self.assertTrue(box["x"] >= 0 and box["x"] + box["width"] <= 320,
                            f"{view} link is cut off: {box}")

    def test_buttons_are_big_enough_to_tap(self):
        self.page.set_viewport_size({"width": 390, "height": 800})
        small = []
        for view in VIEWS:
            self.page.goto("about:blank")
            self.open(view)
            small += self.page.evaluate("""() => [...document.querySelectorAll('button, select, input')]
                .filter(e => e.offsetParent && e.getBoundingClientRect().height < 24)
                .map(e => e.tagName + ' ' + e.innerText)""")
        self.assertEqual(small, [])


class Accessibility(Browser):
    def scan(self, name, found):
        self.page.wait_for_timeout(900)  # let the entry animation finish
        for violation in Axe().run(self.page).response["violations"]:
            nodes = violation["nodes"]
            found.setdefault(f"{violation['impact']}: {violation['id']}: {violation['help']}",
                             []).append(f"{name} x{len(nodes)} e.g. {nodes[0]['target']}")

    def test_automatic_accessibility_scan(self):
        found = {}
        for label, size in (("desktop", (1280, 900)), ("phone", (390, 800))):
            self.page.set_viewport_size({"width": size[0], "height": size[1]})
            for view in VIEWS:
                self.page.goto("about:blank")
                self.open(view)
                self.scan(f"{view}/{label}", found)
            for value in (EICAR_MD5, "8.8.8.8", "192.168.1.10"):
                self.page.goto("about:blank")
                self.open("investigate")
                self.check(value)
                self.scan(f"report {value}/{label}", found)
        report = "\n".join(f"{key}\n    " + "\n    ".join(pages[:4]) for key, pages in found.items())
        self.assertEqual(found, {}, "\n" + report)

    def test_keyboard_only(self):
        self.open()
        for _ in range(12):
            self.page.keyboard.press("Tab")
            if self.page.evaluate("document.activeElement.name") == "ioc":
                break
        self.assertEqual(self.page.evaluate("document.activeElement.name"), "ioc")
        self.page.keyboard.type("CVE-2021-44228")
        self.page.keyboard.press("Enter")
        expect(self.page.locator("#result .verdict")).to_be_visible(timeout=40000)
        invisible = []
        for _ in range(25):
            self.page.keyboard.press("Tab")
            info = self.page.evaluate("""() => { const e = document.activeElement,
                s = getComputedStyle(e), box = e.closest('.ask'), b = box && getComputedStyle(box);
                return {what: e.tagName + ' ' + (e.innerText || e.name || '').slice(0, 30),
                  seen: e === document.body || s.outlineStyle !== 'none' ||
                        (b !== null && b.boxShadow !== 'none')}; }""")
            if not info["seen"]:
                invisible.append(info["what"])
        self.assertEqual(invisible, [], "focused but with no visible outline")

    def test_less_motion_setting_is_respected(self):
        self.page.emulate_media(reduced_motion="reduce")
        self.open()
        self.assertEqual(self.page.evaluate(
            "getComputedStyle(document.querySelector('.radar .sweep')).animationName"), "none")


class Outages(Browser):
    allowed = (r"Failed to load resource", r"NetworkError", r"Failed to fetch",
               r"ERR_CONNECTION_REFUSED", r"CSP blocked connect", r"NS_ERROR",
               # Firefox's privacy heuristic, set off by the test opening 127.0.0.1 itself
               r"classified as a bounce tracker")

    def test_server_stops_and_comes_back(self):
        folder = WORK / "outage"
        folder.mkdir()
        shutil.copy(WORK / "feeds_cache.json", folder)
        app = App(folder).start()
        try:
            self.open("investigate", app.base)
            app.stop()
            self.page.fill("#view-investigate input[name=ioc]", "8.8.8.8")
            self.page.press("#view-investigate input[name=ioc]", "Enter")
            message = self.page.locator("#result .empty p")
            expect(self.page.locator("#result .empty h2")).to_have_text("Could not check that")
            expect(message).to_contain_text("terminal")
            expect(self.page.locator("#live-text")).to_have_text("Server not reachable",
                                                                 timeout=45000)
            app.start()
            expect(self.page.locator("#live")).to_have_class(re.compile(r"\bon\b"),
                                                             timeout=45000)
        finally:
            app.stop()


class Server(unittest.TestCase):
    """The HTTP side, without a browser."""

    def post(self, body, headers=None, **kwargs):
        headers = {"X-Nigraan": "1", **(headers or {})}
        return requests.post(APP.base + "/api/check", data=body, headers=headers, timeout=30)

    def test_bad_requests_are_refused(self):
        self.assertEqual(self.post('{"ioc": "8.8.8.8"}', {"X-Nigraan": ""}).status_code, 403)
        for body in ("not json", "[]", "{}", '{"ioc": null}', '"x"', ""):
            self.assertEqual(self.post(body).status_code, 400, body)
        self.assertEqual(self.post("x" * 200_000).status_code, 400)
        self.assertEqual(requests.get(APP.base + "/api/check").status_code, 404)
        self.assertEqual(requests.post(APP.base + "/api/feed", data="x").status_code, 404)

    def raw(self, text, wait=6):
        with socket.create_connection(("127.0.0.1", APP.port), wait) as sock:
            sock.sendall(text.encode())
            sock.settimeout(wait)
            try:
                return sock.recv(4096).decode(errors="replace").split("\r\n")[0]
            except socket.timeout:
                return "no reply"

    def test_broken_length_header_gets_an_answer(self):
        head = f"POST /api/check HTTP/1.1\r\nHost: 127.0.0.1:{APP.port}\r\nX-Nigraan: 1\r\n"
        for length in ("-1", "abc", "1e9"):
            self.assertIn("400", self.raw(head + f"Content-Length: {length}\r\n\r\n"), length)

    def test_files_outside_the_web_folder_stay_private(self):
        for path in ("/../nigraan.py", "/..%2fnigraan.py", "/%2e%2e/.env", "/.env",
                     "/data/history.jsonl", "/engine/config.py", "/style.css/../../.env",
                     "//etc/passwd", "/fonts/../app.js"):
            reply = self.raw(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            self.assertIn("404", reply, path)

    def test_foreign_host_name_is_refused(self):
        for path in ("/", "/api/history"):
            reply = requests.get(APP.base + path, headers={"Host": "attacker.example"})
            self.assertEqual(reply.status_code, 403, path)

    def test_security_headers(self):
        headers = requests.get(APP.base + "/").headers
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_odd_query_strings(self):
        for query in ("limit=-1", "limit=abc", "limit=99999999999", "limit=0", "q=%00%ff",
                      "kind=nonsense", "feed=nonsense", "q=" + "a" * 5000):
            reply = requests.get(APP.base + "/api/feed?" + query, timeout=30)
            self.assertEqual(reply.status_code, 200, query)
            self.assertLessEqual(len(reply.json()["rows"]), 1000)

    def test_many_people_at_once(self):
        def one(number):
            if number % 3 == 0:
                return self.post(json.dumps({"ioc": "CVE-2021-44228"})).status_code
            path = "/api/overview" if number % 3 == 1 else "/api/feed?q=login"
            return requests.get(APP.base + path, timeout=60).status_code

        start = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
            codes = list(pool.map(one, range(150)))
        took = time.time() - start
        print(f"\n    [timing] 150 requests, 30 at a time: {took:.1f} s", file=sys.stderr)
        self.assertEqual(set(codes), {200})
        history = (WORK / "history.jsonl").read_text().splitlines()
        for line in history:
            json.loads(line)  # no two writes got mixed together

    def test_zz_server_log_has_no_crashes(self):
        self.assertNotIn("Traceback", APP.log.read_text())


if __name__ == "__main__":
    print(f"Browser: {BROWSER}")
    unittest.main(verbosity=2)
