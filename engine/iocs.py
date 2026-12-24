"""Understanding indicators: cleaning, typing and safe display."""
import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit

_OCTET = r"(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PATTERNS = [
    ("cve", re.compile(r"CVE-\d{4}-\d{4,7}", re.I)),
    ("url", re.compile(r"https?://\S+", re.I)),
    ("ipv4", re.compile(rf"({_OCTET}\.){{3}}{_OCTET}")),
    ("md5", re.compile(r"[a-f0-9]{32}", re.I)),
    ("sha1", re.compile(r"[a-f0-9]{40}", re.I)),
    ("sha256", re.compile(r"[a-f0-9]{64}", re.I)),
    ("domain", re.compile(r"([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
                          r"([a-z]{2,63}|xn--[a-z0-9-]{2,59})", re.I)),
]
HASH_TYPES = ("md5", "sha1", "sha256")
_CIDR = re.compile(rf"({_OCTET}\.){{3}}{_OCTET}/\d{{1,2}}")
# 134744072, 0x08080808 and 010.010.010.010 all mean 8.8.8.8 to a browser
_NUMERIC_HOST = re.compile(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", re.I)
NOT_AN_INDICATOR = "That is not an IP, domain, link, file hash or CVE number"
INTERNAL_SUFFIXES = (".local", ".lan", ".internal", ".localhost", ".home.arpa", ".corp")
# Free hosting: anyone can make a page under these, so the platform's age or name
# says nothing about a particular page
PLATFORMS = ("appspot.com", "blogspot.com", "cloudfront.net", "duckdns.org", "firebaseapp.com",
             "github.io", "google.com", "googleapis.com", "netlify.app", "ngrok-free.app",
             "onrender.com", "pages.dev", "r2.dev", "trycloudflare.com", "vercel.app",
             "web.app", "webflow.io", "weebly.com", "wixsite.com", "wixstudio.io", "workers.dev")


def clean(text):
    """Remove control characters, so feed text can't mess with your terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", str(text))


def refang(text):
    """Turn a 'defanged' indicator like hxxp://evil[.]com back into a normal one."""
    value = clean(text).strip().strip("<>\"'").rstrip(",;")
    value = re.sub(r"^hxxp", "http", value, flags=re.I)
    for fake, real in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[://]", "://")):
        value = value.replace(fake, real)
    return value


def defang(value, ioc_type):
    """Make addresses unclickable when we show them (standard SOC practice)."""
    if ioc_type == "url":
        scheme, _, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        return f"{scheme.replace('http', 'hxxp')}://{host.replace('.', '[.]')}{slash}{path}"
    if ioc_type in ("ipv4", "domain", "cidr"):
        return value.replace(".", "[.]")
    return value


def detect_type(value):
    for ioc_type, pattern in PATTERNS:
        if pattern.fullmatch(value):
            return ioc_type
    return "unknown"


def to_ascii(host):
    """A name in another alphabet -> the 'xn--' spelling that DNS and the lists use."""
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def dotted(host):
    """'134744072' -> '8.8.8.8'. Anything that is not a numeric address comes back as it is."""
    if _NUMERIC_HOST.fullmatch(host):
        try:
            return socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            pass
    return host


def normalize(value, ioc_type):
    """One spelling per indicator, so matching against feeds is reliable."""
    if ioc_type in HASH_TYPES:
        return value.lower()
    if ioc_type == "domain":
        return value.lower().rstrip(".")
    if ioc_type == "cve":
        return value.upper()
    if ioc_type == "url":
        try:
            parts = urlsplit(value)
        except ValueError:
            return value
        netloc, host = parts.netloc.lower(), parts.hostname or ""
        usual = dotted(to_ascii(host.rstrip(".")))
        if usual != host:
            login, at, address = netloc.rpartition("@")
            netloc = login + at + usual + address[len(host):]
        default_port = {"http": ":80", "https": ":443"}.get(parts.scheme.lower(), "")
        if default_port and netloc.endswith(default_port):
            netloc = netloc[:-len(default_port)]
        path = "" if parts.path == "/" else parts.path
        return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    return value


def understand(text):
    """What was pasted? Returns (one clean spelling, type).

    Accepts indicators the way they turn up in mails and logs: defanged, with a
    port, with a trailing dot, as a link without http://, or in another alphabet.
    """
    value = refang(text)
    if "://" not in value and not _CIDR.fullmatch(value):
        address = re.split(r"[/?#]", value, maxsplit=1)[0]
        host, colon, port = address.partition(":")
        name = to_ascii(host.rstrip("."))
        if (not colon or port.isdigit()) and detect_type(name) in ("domain", "ipv4"):
            # with a page or a query it is a link; on its own it is just the name
            scheme = "https" if port == "443" else "http"
            value = f"{scheme}://{value}" if value[len(address):].strip("/") else name
    ioc_type = detect_type(value)
    if ioc_type != "unknown":
        value = normalize(value, ioc_type)
    return value, ioc_type


def why_not(text):
    """Why was this not accepted? A sentence that helps the person fix it."""
    value = refang(text)
    try:
        if ipaddress.ip_address(value.strip("[]")).version == 6:
            return "IPv6 addresses are not supported yet"
    except ValueError:
        pass
    if _CIDR.fullmatch(value):
        return ("That is a whole network range; check one address inside it, "
                f"like {value.split('/')[0]}")
    if "@" in value and "://" not in value:
        return "That looks like an email address; check the part after the @"
    return NOT_AN_INDICATOR


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


_PLATFORM_ENDINGS = tuple("." + p for p in PLATFORMS)


def platform_of(host):
    """The free-hosting platform a name lives on, or ''."""
    if not host.endswith(_PLATFORM_ENDINGS):  # quick test first: most names are not
        return ""
    return next(p for p in PLATFORMS if host.endswith("." + p))


def registered_domain(host):
    """'a.b.example.co.in' -> 'example.co.in' (the part somebody actually registered)."""
    labels = host.split(".")
    two_part = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in (
        "ac", "co", "com", "edu", "gov", "net", "org")
    return ".".join(labels[-3 if two_part else -2:])


def parent_domains(host):
    """'a.b.example.co.in' -> ['b.example.co.in', 'example.co.in']: the names it sits under.

    Stops at the registered domain and leaves out free-hosting platforms.
    """
    labels = host.split(".")
    shortest = registered_domain(host).count(".") + 1
    parents = (".".join(labels[i:]) for i in range(1, len(labels) - shortest + 1))
    return [p for p in parents if p not in PLATFORMS]


def is_internal(value, ioc_type):
    """Private addresses and internal names must never be sent to outside services."""
    if ioc_type == "url":
        value = host_of(value)
    try:
        ip = ipaddress.ip_address(value)
        return not ip.is_global or ip.is_multicast
    except ValueError:
        pass
    if ioc_type in ("url", "domain"):
        return "." not in value or value.endswith(INTERNAL_SUFFIXES)
    return False


def load_iocs(path):
    """One indicator per line; '#' starts a comment. Duplicates are dropped."""
    data = path.read_bytes()
    # PowerShell's ">" and Notepad's "Unicode" write UTF-16
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    found = {}
    for line in data.decode(encoding, errors="replace").splitlines():
        value = re.split(r"\s+#", line.strip(), maxsplit=1)[0]
        if value and not value.startswith("#"):
            value = refang(value)
            if value:
                found.setdefault(understand(value)[0], value)
    return list(found.values())
