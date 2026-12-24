[![Nigraan overview — live threat intelligence dashboard](docs/overview.png)](docs/overview.png)

# Nigraan

**The one who keeps watch — live threat intelligence in plain English.**

Give Nigraan an IP address, link, domain, file hash or CVE number. It checks live
threat lists and lookup services and returns a risk score, the evidence behind it,
and what to do next. It never opens the suspicious link.

![version](https://img.shields.io/badge/version-1.0.0-blue)
![python](https://img.shields.io/badge/python-3.13%2B-34d399)
![dependencies](https://img.shields.io/badge/dependencies-3-lightgrey)
![tests](https://img.shields.io/badge/automated%20checks-140%20passing-34d399)
![keys](https://img.shields.io/badge/API%20keys-not%20required-brightgreen)
![license](https://img.shields.io/badge/license-MIT-blue)

[The idea](https://github.com/NeerajBisht-EH/Nigraan#the-idea) · [Quickstart](https://github.com/NeerajBisht-EH/Nigraan#-quickstart) · [Sources](https://github.com/NeerajBisht-EH/Nigraan#-sources) · [How it works](https://github.com/NeerajBisht-EH/Nigraan#-how-it-works) · [The interface](https://github.com/NeerajBisht-EH/Nigraan#-the-interface) · [CLI](https://github.com/NeerajBisht-EH/Nigraan#-command-line-tools) · [Honest limits](https://github.com/NeerajBisht-EH/Nigraan#-honest-limits) · [Roadmap](https://github.com/NeerajBisht-EH/Nigraan#-roadmap)

* * *

## The idea

Threat intelligence is scattered across dozens of websites and APIs. To check one
suspicious link you open five tabs, copy addresses between them, and still end up
unsure whether the answer means anything.

Nigraan closes that gap:

> **Paste → check → score → explain.** Every verdict shows *which* list or lookup
> said so and *why*, and **NOT LISTED never means safe.**

|  |  |
| --- | --- |
| **Input** | An IP, domain, link, file hash or CVE — typed, pasted, or a whole file of them |
| **Output** | A risk score with evidence, a terminal dashboard, a web app, CSV/JSON exports, SIEM and webhook sends |
| **Runtime** | 3 Python packages, no build step, 10 live lists that work with **no API keys** |
| **Platform** | Linux (tested on Kali), any modern browser, Python 3.13+ |

* * *

## 🚀 Quickstart

```bash
git clone https://github.com/NeerajBisht-EH/Nigraan.git
cd Nigraan
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python nigraan.py                 # interactive prompt
python nigraan.py web --open      # web app on http://localhost:8050
```

No API keys are needed. Copy `.env.example` to `.env` to add optional ones
(VirusTotal, AbuseIPDB, abuse.ch, MISP).

* * *

## 📡 Sources

| Live lists (downloaded and matched on your machine) | Lookups (the indicator is sent) |
|---|---|
| [OpenPhish](https://openphish.com), [Phishing Army](https://phishing.army) | [Shodan InternetDB](https://internetdb.shodan.io) (IPs) |
| [URLhaus](https://urlhaus.abuse.ch)\*, [ThreatFox](https://threatfox.abuse.ch)\* | [CIRCL hashlookup](https://hashlookup.circl.lu) (file hashes) |
| [Feodo Tracker](https://feodotracker.abuse.ch), [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Domain registries (RDAP) and DNS |
| [blocklist.de](https://www.blocklist.de), [Emerging Threats](https://rules.emergingthreats.net), [CINS Army](https://cinsscore.com) | [VirusTotal](https://www.virustotal.com)\* |
| [SANS DShield](https://isc.sans.edu), [Tor exit list](https://check.torproject.org) | [AbuseIPDB](https://www.abuseipdb.com)\* |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Your own [MISP](https://www.misp-project.org)\* |

\* needs a key.

The data belongs to these providers and each has its own terms. Some (for example
DShield, URLhaus, ThreatFox and the public VirusTotal API) limit commercial use.
This project is meant for learning and personal use.

* * *

## 🧠 How it works

```
   10 lists free, 2 with a free key           lookup services
   OpenPhish · Phishing Army · KEV · …        InternetDB · hashlookup
   downloaded onto your machine               RDAP · DNS · VirusTotal*
                │                                       │
                ▼                                       ▼
       ┌──────────────────────────────────────────────────────┐
       │   engine/feeds.py               engine/lookups.py    │  ask, cache,
       └───────────────────────┬──────────────────────────────┘  keep evidence
                               ▼
       ┌──────────────────────────────────────────────────────┐
       │   engine/scoring.py                                 │  strongest source
       │   +5 for every other source that says 40 or more    │  → 0-100
       └───────────────────────┬──────────────────────────────┘
                               ▼
                  ┌────────────┴─────────────┐
                  ▼                          ▼
         engine/cli.py               engine/server.py
         check · scan · watch        web app (no build step)
                  │                          │
                  └────────────┬─────────────┘
                               ▼
              exports (CSV/JSON) · SIEM · webhook · history
```

**1. Download.** The lists refresh on their own schedules and are cached, so the
last known data still works offline. A failing source never stops the others.

**2. Ask.** Anything the lists cannot answer goes to a lookup: InternetDB for
addresses, hashlookup for file hashes, registries and DNS for domains. Optional
keys add VirusTotal, AbuseIPDB and your own MISP. The suspicious link itself is
never opened.

**3. Score.** The strongest source sets the score; each *other* source that says
40 or more adds 5. HIGH is 70+, MEDIUM 40+, LOW above 0 — otherwise the answer is
NOT LISTED, or UNKNOWN when no source could answer. Private addresses are marked
INTERNAL and never sent anywhere.

**4. Explain.** Every verdict carries its evidence: which list matched, when the
entry was seen, what each lookup returned. A wrong answer can always be traced.

**5. Watch.** `watch` is a full-screen live monitor; the web page refreshes
itself; `feeds` shows every list's age and status.

**6. Act.** Export a block list or CSV, send results to a SIEM or webhook as
JSONL, keep a history of everything you checked.

* * *

## 🖥 The interface

A dark operations dashboard for the browser, and a matching terminal UI — both
read the same engine, so a check looks the same wherever you run it.

| Overview — lists, scores, newest entries | Investigate — one indicator, all the evidence |
| --- | --- |
| [![Overview](docs/overview.png)](docs/overview.png) | [![Investigate](docs/investigate.png)](docs/investigate.png) |

**Design notes**

- **Zero external assets** — fonts are bundled (SIL OFL), icons are inline, no CDN
  and no analytics. Only the live lists need the network.
- **Checked from 320 to 1920 px wide** — no sideways scrolling; the menu fits a
  phone screen (360 px and up).
- **Keyboard and accessibility first** — the test suite drives the whole app with
  the keyboard alone and runs an automated accessibility scan; reduced-motion
  settings are respected.
- **Hostile input stays text** — pasted HTML or scripts are shown inert, never
  executed (tested).
- **Honest labelling** — NOT LISTED is never presented as safe, and INTERNAL
  addresses are never sent to any source.

More detail: [`REPORT.md`](REPORT.md) · [`TEST_REPORT.md`](TEST_REPORT.md) · [`ACCURACY.md`](ACCURACY.md)

* * *

## ⌨️ Command-line tools

```
# Investigate one or more indicators (add -d for detail, --json for JSON)
python nigraan.py check 8.8.8.8 example.com --json

# Scan a whole file and save a report (optionally --elastic / --webhook)
python nigraan.py scan iocs/sample.txt

# Newest entries on the live lists
python nigraan.py latest --source kev --type ip

# Full-screen live monitor
python nigraan.py watch

# Status of every list
python nigraan.py feeds --force

# Save a block list or CSV
python nigraan.py export --type ip

# Start the web app
python nigraan.py web --port 8050 --open
```

![Terminal scan](docs/cli.png)

* * *

## ✅ Tests

```bash
python -m unittest discover tests   # 47 offline checks
python tests/e2e_cli.py             # 51 — the real commands on live data
python tests/e2e_web.py             # 42 — the web app in a real browser
python tests/accuracy.py            # rewrites ACCURACY.md (needs internet)
```

**140 automated checks** cover the scoring, every parser, pasted-text handling,
the terminal commands end to end, and the web app in Chromium *and* Firefox —
including keyboard-only use, an accessibility scan, phone-width screens, hostile
input, a 150-request load test and server restarts. The accuracy script measures
real detection rates against data from sources Nigraan does not download.

Run them before you trust any number the app prints.

* * *

## 🔒 Honest limits

This is a triage aid, not a substitute for a SOC or for thinking.

- **NOT LISTED never means safe.** Scores are hand-chosen rules, not a trained or
  certified model. With no keys it caught only 18–36% of fresh bad IPs, domains
  and links, and none of the new malware hashes; it raised 0 false alarms on 400
  well-known harmless items and 1 on 10,000 names under popular sites. The figures
  move with the lists — one list measured 18% and 13% on the same day as it
  shrank. See [ACCURACY.md](ACCURACY.md) for the date of any number you quote.
- **No IPv6 yet.** IPv6 addresses are not looked up.
- **The web app has no login.** It binds to 127.0.0.1 by default and refuses other
  Host names. It is a local tool; do not expose it to a network.
- **Rate limits are real.** Lists refresh at their providers' pace (hourly or
  slower), so an entry can be minutes old when you see it.
- **Real API keys, Elasticsearch and webhook services were tested only against
  local stand-ins**, not the live commercial services.
- **Terms vary by provider** — some limit commercial use (see Sources). Use Nigraan
  only on data and networks you are allowed to check.

* * *

## 🗺 Roadmap

In the order they would be built:

- IPv6 support
- Email check: judge every link and address inside a `.eml` file
- Log watcher: follow a log file, alert the moment a listed IP appears
- A personal allow list to silence known false alarms
- Alerts when CISA adds a flaw in software you use
- Trend charts from the check history
- Login and HTTPS so a team can share it
- STIX/TAXII and MISP export

* * *

## 📁 Project layout

```
nigraan/
├── nigraan.py        entry point — check, scan, latest, watch, feeds, export, web
├── engine/           feeds, lookups, scoring, investigation, terminal UI, web server
├── web/              the web app — one page, no build step, bundled fonts
├── iocs/sample.txt   a demo list to scan
├── tests/            47 offline · 51 terminal · 42 browser · accuracy.py
├── docs/             screenshots used in this README
├── .env.example      optional API keys
├── requirements.txt  requests, python-dotenv, rich
└── LICENSE           MIT
```

Fonts: Fraunces and Plus Jakarta Sans, under the SIL Open Font License (see `web/fonts/`).

* * *

## 👤 Author

**Neeraj Bisht** — B.Tech (CSCQ), Quantum University, Roorkee
GitHub: [@NeerajBisht-EH](https://github.com/NeerajBisht-EH)

Built as a defensive-security project: watch the lists yourself, understand every
verdict, automate later.

## 📄 License

[MIT](LICENSE) © 2026 Neeraj Bisht — use it, fork it, cite it.
The threat lists belong to their providers; their terms are listed under Sources.

**NOT LISTED never means safe.**
