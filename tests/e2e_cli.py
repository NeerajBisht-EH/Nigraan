"""End-to-end tests of the command line: real commands, real live data.

    python tests/e2e_cli.py            # needs internet, about 3 minutes

Everything runs in a temporary folder with its own data directory. Your .env keys
are switched off, so the test never spends your API quota.
"""
import csv
import ctypes
import fcntl
import ipaddress
import json
import os
import pty
import random
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = str(ROOT / "nigraan.py")
EICAR = {"md5": "44d88612fea8a8f36de82e1278abb02f",
         "sha1": "3395856ce81f2b7382dee72602f798b642f14140",
         "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}
DEAD_PROXY = {name: "http://127.0.0.1:9" for name in
              ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
NO_KEYS = {name: "" for name in ("VT_API_KEY", "ABUSEIPDB_KEY", "ABUSECH_AUTH_KEY",
                                 "MISP_URL", "MISP_KEY", "ES_URL", "WEBHOOK_URL")}
PRIVATE = [ipaddress.ip_network(n) for n in
           ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]
WELL_KNOWN = """google.com youtube.com facebook.com instagram.com whatsapp.com github.com
microsoft.com apple.com amazon.com amazon.in wikipedia.org twitter.com x.com linkedin.com
netflix.com paypal.com yahoo.com bing.com live.com office.com zoom.us reddit.com
flipkart.com paytm.com onlinesbi.sbi sbi.co.in hdfcbank.com icicibank.com irctc.co.in
npci.org.in uidai.gov.in incometax.gov.in cloudflare.com mozilla.org""".split()

WORK = DATA = None


def setUpModule():
    global WORK, DATA
    WORK = Path(tempfile.mkdtemp(prefix="nigraan-cli-"))
    DATA = WORK / "data"
    DATA.mkdir()
    seed = os.environ.get("NIGRAAN_E2E_CACHE")
    for name in ("feeds_cache.json", "rdap_servers.json"):
        if seed and (Path(seed) / name).exists():
            shutil.copy(Path(seed) / name, DATA / name)
    result = run("feeds")
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)


def tearDownModule():
    shutil.rmtree(WORK, ignore_errors=True)


def environment(extra=None, data=None):
    return {**os.environ, **NO_KEYS, "NIGRAAN_DATA": str(data or DATA), "COLUMNS": "200",
            "PYTHONUNBUFFERED": "1", "NO_PROXY": "127.0.0.1,localhost", **(extra or {})}


def run(*args, env=None, data=None, cwd=None, timeout=180):
    return subprocess.run([sys.executable, APP, *args], capture_output=True, text=True,
                          env=environment(env, data), cwd=cwd or WORK, timeout=timeout)


def reports(result):
    """Every line of --json output must be one report."""
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def cached(key, kind, count):
    items = json.loads((DATA / "feeds_cache.json").read_text())[key]["items"]
    values = sorted({i["value"] for i in items if i["type"] == kind})
    return random.Random(1).sample(values, min(count, len(values)))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def terminal(args, keys, env=None, rows=30, cols=120, timeout=40):
    """Run a command in a real pseudo-terminal and type into it.

    keys is a list of (what to type, text to wait for before typing it).
    Returns (exit code or None if it hung, screen text, raw bytes).
    """
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(WORK)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.execve(sys.executable, [sys.executable, APP, *args], environment(
            {"TERM": "xterm-256color", "COLUMNS": str(cols), "LINES": str(rows), **(env or {})}))
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    raw, seen = bytearray(), 0

    def screen(data):
        return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", data.decode(errors="replace"))

    def pump(seconds):
        if select.select([fd], [], [], seconds)[0]:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                return False
            raw.extend(chunk)
            return bool(chunk)
        return True

    for text, wait_for in keys:
        end = time.time() + timeout
        while wait_for and wait_for not in screen(raw[seen:]) and time.time() < end:
            if not pump(0.2):
                break
        time.sleep(0.3)
        seen = len(raw)
        os.write(fd, text)
    end, code = time.time() + timeout, None
    while time.time() < end:
        pump(0.2)
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            code = os.waitstatus_to_exitcode(status)
            break
    if code is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    while select.select([fd], [], [], 0.1)[0]:
        if not pump(0):
            break
    os.close(fd)
    return code, screen(raw), bytes(raw)


def child_setup():
    """Ctrl+C works in the child, and the child never outlives the test run."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


class Base(unittest.TestCase):
    def assertClean(self, result):
        output = result.stdout + result.stderr
        self.assertNotIn("Traceback", output, output[-1500:])


class Help(Base):
    def test_main_help_lists_every_command(self):
        result = run("--help")
        self.assertEqual(result.returncode, 0)
        for command in ("check", "scan", "feeds", "latest", "watch", "export", "web"):
            self.assertIn(command, result.stdout)

    def test_every_command_has_help(self):
        for command in ("check", "scan", "feeds", "latest", "watch", "export", "web"):
            result = run(command, "--help")
            self.assertEqual(result.returncode, 0, command)
            self.assertIn("usage", result.stdout)

    def test_unknown_command_is_rejected_cleanly(self):
        result = run("explode")
        self.assertEqual(result.returncode, 2)
        self.assertClean(result)


class Check(Base):
    def verdicts(self, *values):
        result = run("check", *values, "--json")
        self.assertClean(result)
        return reports(result)

    def test_known_answers_for_every_type(self):
        found = self.verdicts(*EICAR.values(), "CVE-2021-44228", "CVE-2016-2183", "8.8.8.8",
                              "192.168.1.10", "printer.local", "http://10.0.0.5/admin")
        summary = [(r["ioc_type"], r["verdict"]) for r in found]
        self.assertEqual(summary, [
            ("md5", "HIGH"), ("sha1", "HIGH"), ("sha256", "HIGH"), ("cve", "HIGH"),
            ("cve", "NOT LISTED"), ("ipv4", "NOT LISTED"), ("ipv4", "INTERNAL"),
            ("domain", "INTERNAL"), ("url", "INTERNAL")])

    def test_everything_on_a_list_is_flagged(self):
        values = (cached("blocklistde", "ipv4", 10) + cached("cins", "ipv4", 10)
                  + cached("openphish", "url", 10) + cached("phishingarmy", "domain", 10)
                  + [str(ipaddress.ip_network(n)[1]) for n in cached("drop", "cidr", 5)])
        found = self.verdicts(*values)
        self.assertEqual(len(found), len(values))
        missed = [(r["ioc"], r["verdict"]) for r in found if r["verdict"] not in ("HIGH", "MEDIUM")]
        self.assertEqual(missed, [])

    def test_defanged_and_decorated_input(self):
        found = self.verdicts("hxxp://example[.]com/a", "example(.)com", "'8[.]8[.]8[.]8'",
                              "<example.com>", "cve-2021-44228", EICAR["md5"].upper(),
                              "EXAMPLE.COM,")
        self.assertEqual([r["ioc"] for r in found], [
            "http://example.com/a", "example.com", "8.8.8.8", "example.com",
            "CVE-2021-44228", EICAR["md5"], "example.com"])

    def test_domain_with_trailing_dot_as_in_dns_logs(self):
        found = self.verdicts("example.com.")
        self.assertEqual([(r["ioc"], r["ioc_type"]) for r in found], [("example.com", "domain")])

    def test_address_with_port_as_in_firewall_logs(self):
        found = self.verdicts("8.8.8.8:443", "example.com:8080")
        self.assertEqual([(r["ioc"], r["ioc_type"]) for r in found],
                         [("8.8.8.8", "ipv4"), ("example.com", "domain")])

    def test_link_pasted_without_http(self):
        found = self.verdicts("example.com/login", "www.example.com/a?b=1")
        self.assertEqual([r["ioc_type"] for r in found], ["url", "url"])

    def test_lookalike_domain_in_other_alphabet(self):
        found = self.verdicts("\u0430pple.com")  # the first letter is Cyrillic
        self.assertEqual([(r["ioc"], r["ioc_type"]) for r in found],
                         [("xn--pple-43d.com", "domain")])

    def test_disguised_ip_link_is_not_called_internal(self):
        found = self.verdicts("http://134744072/", "http://0x08080808/x")  # both are 8.8.8.8
        self.assertEqual([r["ioc"] for r in found], ["http://8.8.8.8", "http://8.8.8.8/x"])
        self.assertNotIn("INTERNAL", [r["verdict"] for r in found])

    def test_junk_is_refused_without_crashing(self):
        for value in ("hello", "", "!!!", "999.1.1.1", "CVE-99-1", "a" * 5000, "http://",
                      "--", "../../etc/passwd", "; rm -rf /"):
            result = run("check", "--", value)
            self.assertEqual(result.returncode, 1, repr(value))
            self.assertClean(result)

    def test_ipv6_gets_a_helpful_message(self):
        result = run("check", "2001:4860:4860::8888")
        self.assertEqual(result.returncode, 1)
        self.assertIn("IPv6", result.stdout + result.stderr)

    def test_json_output_stays_pure_with_bad_input(self):
        result = run("check", "hello", "8.8.8.8", "--json")
        self.assertEqual(result.returncode, 1)
        self.assertEqual([r["ioc"] for r in reports(result)], ["8.8.8.8"])
        self.assertIn("hello", result.stderr)

    def test_names_under_a_listed_phishing_domain(self):
        listed = [d for d in cached("phishingarmy", "domain", 60) if d.count(".") == 1][:5]
        found = self.verdicts(*(f"secure-login.{d}" for d in listed))
        self.assertEqual(len(found), 5)
        self.assertEqual([r["ioc"] for r in found if not r["flagged"]], [])

    def test_range_and_email_address_say_what_to_do(self):
        for value, clue in (("10.0.0.0/8", "range"), ("someone@example.com", "email")):
            result = run("check", value)
            self.assertEqual(result.returncode, 1, value)
            self.assertIn(clue, result.stdout)

    def test_readable_report_and_details(self):
        short = run("check", "CVE-2021-44228")
        full = run("check", "CVE-2021-44228", "-d")
        self.assertIn("HIGH", short.stdout)
        self.assertIn("risk", short.stdout)
        self.assertIn("fix:", full.stdout)
        self.assertNotIn("fix:", short.stdout)


class Scan(Base):
    def write(self, name, data):
        path = WORK / name
        path.write_bytes(data)
        return str(path)

    def saved(self, name):
        return [json.loads(line) for line in (WORK / name).read_text().splitlines()]

    def test_sample_file(self):
        result = run("scan", str(ROOT / "iocs" / "sample.txt"), "--out", "sample.jsonl")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(self.saved("sample.jsonl")), 5)
        for word in ("HIGH", "NOT LISTED", "INTERNAL", "Full report saved"):
            self.assertIn(word, result.stdout)

    def test_messy_file_with_comments_duplicates_and_windows_endings(self):
        text = ("\ufeff# header\r\n\r\n8.8.8.8\r\n8[.]8[.]8[.]8  # same again\r\n"
                "Example.COM\r\nexample.com.\r\nnot an indicator\r\nCVE-2021-44228,\r\n")
        result = run("scan", self.write("messy.txt", text.encode()), "--out", "messy.jsonl")
        self.assertClean(result)
        self.assertEqual(sorted(r["ioc"] for r in self.saved("messy.jsonl")),
                         ["8.8.8.8", "CVE-2021-44228", "example.com"])
        self.assertIn("not an indicator", result.stdout)

    def test_file_saved_by_powershell_utf16(self):
        path = self.write("utf16.txt", "8.8.8.8\r\nexample.com\r\n".encode("utf-16"))
        result = run("scan", path, "--out", "utf16.jsonl")
        self.assertClean(result)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(self.saved("utf16.jsonl")), 2)

    def test_file_with_odd_bytes(self):
        path = self.write("latin.txt", b"# caf\xe9 log\n8.8.8.8\n")
        result = run("scan", path, "--out", "latin.jsonl")
        self.assertClean(result)
        self.assertEqual(result.returncode, 0)

    def test_empty_missing_and_folder_inputs(self):
        for path in (self.write("empty.txt", b"\n# nothing\n"), str(WORK / "missing.txt"),
                     str(WORK)):
            result = run("scan", path)
            self.assertEqual(result.returncode, 1, path)
            self.assertClean(result)

    def test_report_folder_is_created_and_bad_target_is_explained(self):
        path = self.write("one.txt", b"8.8.8.8\n")
        self.assertEqual(run("scan", path, "--out", "a/b/c.jsonl").returncode, 0)
        self.assertTrue((WORK / "a/b/c.jsonl").exists())
        result = run("scan", path, "--out", str(WORK))
        self.assertClean(result)
        self.assertNotEqual(result.returncode, 0)

    def test_hundred_addresses_finish_quickly(self):
        path = self.write("many.txt", "\n".join(cached("cins", "ipv4", 100)).encode())
        start = time.time()
        result = run("scan", path, "--out", "many.jsonl", timeout=400)
        took = time.time() - start
        print(f"\n    [timing] 100 addresses scanned in {took:.0f} s", file=sys.stderr)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(self.saved("many.jsonl")), 100)
        self.assertLess(took, 90)


class Lists(Base):
    def rows(self, *args):
        result = run("latest", *args)
        self.assertClean(result)
        lines = [line for line in result.stdout.splitlines() if line.startswith("│")]
        rows = [[cell.strip() for cell in line.strip("│").split("│")] for line in lines]
        return result, rows[1:]  # the first one is the table's header

    def test_feeds_shows_ten_live_and_two_needing_a_key(self):
        result = run("feeds")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count("needs a free key"), 2)
        self.assertEqual(result.stdout.count("●"), 10)

    def test_feeds_force_downloads_again(self):
        before = json.loads((DATA / "feeds_cache.json").read_text())["kev"]["updated"]
        self.assertEqual(run("feeds", "--force").returncode, 0)
        self.assertGreater(json.loads((DATA / "feeds_cache.json").read_text())["kev"]["updated"],
                           before)

    def test_latest_count_and_filters(self):
        self.assertEqual(len(self.rows()[1]), 20)
        self.assertEqual(len(self.rows("-n", "7")[1]), 7)
        self.assertEqual({r[0] for r in self.rows("--source", "kev")[1]}, {"CISA KEV"})
        self.assertLessEqual({r[1] for r in self.rows("--type", "ip")[1]}, {"ipv4", "cidr"})
        self.assertEqual({r[1] for r in self.rows("--type", "url")[1]}, {"url"})

    def test_latest_refuses_zero_or_negative_counts(self):
        for number in ("0", "-5"):
            result = run("latest", "-n", number)
            self.assertEqual(result.returncode, 2, number)
            self.assertClean(result)

    def test_latest_unknown_source_names_the_choices(self):
        result = run("latest", "--source", "nonsense")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("openphish", result.stdout + result.stderr)


class Export(Base):
    def lines(self, kind):
        result = run("export", "--type", kind, "--out", f"{kind}.txt")
        self.assertEqual(result.returncode, 0, result.stdout)
        text = (WORK / f"{kind}.txt").read_text()
        values = [v for v in text.splitlines() if v and not v.startswith("#")]
        self.assertIn(f"{len(values):,} {kind}", result.stdout)
        return values, result

    def test_ip_blocklist_is_safe_to_apply(self):
        values, _ = self.lines("ip")
        self.assertGreater(len(values), 10000)
        self.assertEqual(len(values), len(set(values)))
        dangerous = [v for v in values
                     if any(ipaddress.ip_network(v).overlaps(p) for p in PRIVATE)]
        self.assertEqual(dangerous, [], "private addresses in the blocklist")
        tor_only = json.loads((DATA / "feeds_cache.json").read_text())
        others = {i["value"] for k, s in tor_only.items() if k not in ("tor", "dshield")
                  for i in s["items"]}
        leaked = [i["value"] for i in tor_only["tor"]["items"]
                  if i["value"] not in others and i["value"] in set(values)]
        self.assertEqual(leaked, [], "Tor exits must not be blocklisted")

    def test_domain_blocklist_has_no_famous_sites(self):
        values, _ = self.lines("domain")
        self.assertGreater(len(values), 100000)
        bad = [v for v in values if not re.fullmatch(r"[a-z0-9_.-]+\.[a-z0-9-]+", v)]
        self.assertEqual(bad[:5], [])
        self.assertEqual(sorted(set(values) & set(WELL_KNOWN)), [])

    def test_csv_and_cve_exports(self):
        for kind in ("url", "cve"):
            result = run("export", "--type", kind, "--format", "csv", "--out", f"{kind}.csv")
            self.assertEqual(result.returncode, 0)
            with open(WORK / f"{kind}.csv", newline="") as handle:
                rows = list(csv.reader(handle))
            self.assertEqual(rows[0], ["indicator", "type", "source", "meaning", "listed_on"])
            self.assertGreater(len(rows), 100)
            self.assertFalse([r for r in rows[1:] if r[0].startswith(("=", "+", "-", "@"))])

    def test_empty_hash_export_says_why(self):
        _, result = self.lines("hash")
        self.assertIn("abuse.ch", result.stdout)

    def test_unwritable_target_is_explained(self):
        result = run("export", "--out", str(WORK))
        self.assertClean(result)
        self.assertNotEqual(result.returncode, 0)


class Interactive(Base):
    def test_shell_session(self):
        code, text, _ = terminal([], [
            (b"help\r", "❯"), (b"details\r", "❯"), (b"CVE-2021-44228\r", "❯"),
            (b"check 8.8.8.8\r", "❯"), (b"latest\r", "❯"), (b"feeds\r", "❯"),
            (b"nonsense words\r", "❯"), (b"\r", "❯"), (b"quit\r", "❯")])
        self.assertEqual(code, 0, text[-800:])
        self.assertNotIn("Traceback", text)
        for expected in ("Details on", "fix:", "CISA KEV", "Stay watchful", "not an IP"):
            self.assertIn(expected, text)
        self.assertIn("8[.]8[.]8[.]8", text, "typing 'check <item>' should work in the shell")

    def test_shell_leaves_cleanly_on_ctrl_d_and_ctrl_c(self):
        for key in (b"\x04", b"\x03"):
            code, text, _ = terminal([], [(key, "❯")])
            self.assertEqual(code, 0, repr(key))
            self.assertNotIn("Traceback", text)

    def test_watch_runs_and_stops_cleanly(self):
        code, text, raw = terminal(["watch"], [(b"\x03", "NIGRAAN WATCH")])
        self.assertEqual(code, 0)
        self.assertNotIn("Traceback", text)
        self.assertIn("lists", text)
        self.assertIn(b"\x1b[?1049l", raw, "the normal screen must be restored")

    def test_watch_in_a_tiny_window(self):
        code, text, _ = terminal(["watch"], [(b"\x03", "NIGRAAN")], rows=8, cols=40)
        self.assertEqual(code, 0)
        self.assertNotIn("Traceback", text)


class Terminals(Base):
    def test_piping_into_head_does_not_crash(self):
        command = f"'{sys.executable}' '{APP}' latest -n 3000 | head -n 3"
        result = subprocess.run(command, shell=True, capture_output=True, text=True,
                                env=environment(), cwd=WORK, timeout=120)
        self.assertClean(result)
        self.assertNotIn("BrokenPipe", result.stderr)

    def test_narrow_screen(self):
        for args in (("check", "CVE-2021-44228"), ("feeds",), ("latest", "-n", "5"),
                     ("scan", str(ROOT / "iocs" / "sample.txt"))):
            result = run(*args, env={"COLUMNS": "40"})
            self.assertEqual(result.returncode, 0, args)
            self.assertClean(result)

    def test_colours_on_in_a_terminal_and_off_with_no_color(self):
        _, _, coloured = terminal(["check", "CVE-2021-44228"], [])
        _, text, plain = terminal(["check", "CVE-2021-44228"], [], env={"NO_COLOR": "1"})
        self.assertRegex(coloured, rb"\x1b\[[0-9;]*38;[25];")  # 256 or true colour
        self.assertNotRegex(plain, rb"\x1b\[[0-9;]*(3|4)8;")
        self.assertIn("HIGH", text)


class WebCommand(Base):
    def start(self, port):
        process = subprocess.Popen(
            [sys.executable, APP, "web", "--port", str(port)], cwd=WORK, env=environment(),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            preexec_fn=child_setup)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        return process

    def test_start_port_clash_and_ctrl_c(self):
        port = free_port()
        server = self.start(port)
        try:
            second = run("web", "--port", str(port), timeout=60)
            self.assertEqual(second.returncode, 1)
            self.assertIn("Cannot use port", second.stdout)
            server.send_signal(signal.SIGINT)
            output, _ = server.communicate(timeout=30)
            self.assertEqual(server.returncode, 0, output)
            self.assertNotIn("Traceback", output)
        finally:
            if server.poll() is None:
                server.kill()

    def test_impossible_port_numbers_are_explained(self):
        for port in ("70000", "-1"):
            result = run("web", "--port", port, timeout=60)
            self.assertNotEqual(result.returncode, 0)
            self.assertClean(result)


class Failures(Base):
    def folder(self, name, cache=None):
        folder = WORK / name
        folder.mkdir(exist_ok=True)
        if cache is not None:
            (folder / "feeds_cache.json").write_text(cache)
        return folder

    def test_offline_first_run(self):
        data = self.folder("offline")
        result = run("check", "CVE-2021-44228", EICAR["md5"], "example.org", "--json",
                     env=DEAD_PROXY, data=data)
        self.assertClean(result)
        self.assertEqual(result.returncode, 0)
        found = reports(result)
        self.assertEqual([r["verdict"] for r in found][:2], ["UNKNOWN", "UNKNOWN"])
        listing = run("feeds", env=DEAD_PROXY, data=data)
        self.assertIn("Could not connect", listing.stdout)
        self.assertClean(listing)

    def test_offline_with_older_lists_still_works(self):
        data = self.folder("stale", (DATA / "feeds_cache.json").read_text())
        result = run("check", "CVE-2021-44228", "--json", env=DEAD_PROXY, data=data)
        self.assertEqual(reports(result)[0]["verdict"], "HIGH")

    def test_wrong_keys_are_reported_and_never_printed(self):
        secret = "WRONGKEY0123456789SECRET"
        keys = {"VT_API_KEY": secret, "ABUSEIPDB_KEY": secret, "ABUSECH_AUTH_KEY": secret}
        data = self.folder("badkeys", (DATA / "feeds_cache.json").read_text())
        result = run("check", "8.8.8.8", "--json", env=keys, data=data)
        self.assertClean(result)
        errors = {f["source"]: f["summary"] for f in reports(result)[0]["findings"]
                  if f["status"] == "error"}
        self.assertEqual(sorted(errors), ["AbuseIPDB", "VirusTotal"])
        feeds = run("feeds", env=keys, data=data)
        self.assertIn("403", feeds.stdout)
        everything = result.stdout + feeds.stdout + "".join(
            p.read_text(errors="replace") for p in data.iterdir())
        self.assertNotIn(secret, everything)

    def test_damaged_cache_file_is_ignored(self):
        for text in ("garbage{{{", "[]", '{"kev": 5}', '{"kev": {"items": "x"}}', ""):
            data = self.folder("damaged", text)
            result = run("check", "192.168.1.1", env=DEAD_PROXY, data=data)
            self.assertClean(result)
            self.assertEqual(result.returncode, 0, repr(text))

    def test_keyed_list_left_in_cache_is_not_used_without_the_key(self):
        cache = json.loads((DATA / "feeds_cache.json").read_text())
        cache["threatfox"] = {"updated": 1, "tried": 1, "error": None, "items": [
            {"value": "example.org", "type": "domain", "score": 90, "label": "Old entry",
             "seen": "", "info": {}, "added": 1}]}
        data = self.folder("leftover", json.dumps(cache))
        found = reports(run("check", "example.org", "--json", data=data))[0]
        self.assertNotIn("ThreatFox", [f["source"] for f in found["findings"]])

    def test_mistyped_setting_does_not_crash(self):
        result = run("check", "192.168.1.1", env={"HTTP_TIMEOUT": "ten",
                                                 "VT_RATE_LIMIT_SLEEP": "15s"})
        self.assertClean(result)
        self.assertEqual(result.returncode, 0)


class Siem(Base):
    def test_send_to_stand_in_elasticsearch_and_webhook(self):
        received = []

        class StandIn(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"errors": false}')

            def log_message(self, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            result = run("scan", str(ROOT / "iocs" / "sample.txt"), "--elastic", "--webhook",
                         "--out", "siem.jsonl", env={"ES_URL": base, "WEBHOOK_URL": base + "/hook"})
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual([path for path, _ in received], ["/_bulk?refresh=true", "/hook"])
        self.assertEqual(len(received[0][1].strip().split(b"\n")), 10)
        self.assertEqual(json.loads(received[1][1])["event_count"], 5)

    def test_unreachable_siem_is_reported(self):
        result = run("scan", str(ROOT / "iocs" / "sample.txt"), "--elastic", "--webhook",
                     "--out", "down.jsonl", env={"ES_URL": "http://127.0.0.1:9",
                                                 "WEBHOOK_URL": "http://127.0.0.1:9/x"})
        self.assertEqual(result.returncode, 2)
        self.assertClean(result)
        self.assertIn("failed", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
