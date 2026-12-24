# Nigraan: project report

**Nigraan** (निगरान) is Hindi/Urdu for *the one who keeps watch*.

| Identity | |
|---|---|
| Tagline | The one who keeps watch |
| Mark | An open eye |
| Colours | White cream, blush pink, blue |
| Type | Fraunces (headings), Plus Jakarta Sans (text) |

**What it is:** a threat intelligence tool for defenders. Give it an IP address, link, domain, file hash or CVE number. It checks live threat lists and lookup services, then answers with a risk score, the reasons, and what to do next. It runs in the terminal and as a web app.

![Web app](docs/overview.png)

![Terminal](docs/cli.png)

---

## 1. Real-life use, with examples

The results below come from real runs while building the tool, shortened to fit. Lists change every hour, so yours will differ.

### A. "Your account is blocked, click here"

A suspicious link arrives by SMS, WhatsApp or email. Do not click it. Ask Nigraan:

```bash
python nigraan.py check 'hxxp://www[.]verification-protection-center[.]vercel[.]app'
```

```text
HIGH   risk 90/100   flagged by 2 of 3 sources
Block the link and its domain, then find out who opened it.
  ● OpenPhish                85   Listed: Phishing page
  ● Phishing Army            75   The link's site is listed: Phishing domain
  ○ DNS                           Points to 216.198.79.67, 64.29.17.67
  ? Domain registry (RDAP)        Page on the free hosting platform vercel.app:
                                  anyone can create one, so age tells nothing
```

**You would:** block it and warn others. In India, if money was lost, call **1930** or report at cybercrime.gov.in.

The same check in the web app:

![Investigate page](docs/investigate.png)

### B. Someone is guessing your SSH password

On a Linux server, collect the addresses that failed to log in, then scan them:

```bash
sudo journalctl -u ssh | grep "Failed password" | grep -oE "from [0-9.]+" \
  | awk '{print $2}' | sort -u > ssh_ips.txt
python nigraan.py scan ssh_ips.txt
```

Result for a test list of three attackers, Google DNS and a home-network address:

```text
HIGH         70   1[.]214[.]214[.]114    blocklist.de: SSH password-guessing attacker
HIGH         70   1[.]222[.]42[.]237     blocklist.de: SSH password-guessing attacker
HIGH         70   1[.]222[.]80[.]212     blocklist.de: SSH password-guessing attacker
NOT LISTED    0   8[.]8[.]8[.]8          Not on any of the 7 lists
INTERNAL      0   192[.]168[.]1[.]10     Kept on your computer, nothing was sent
```

**You would:** block the HIGH ones and switch off password login.

### C. "Is this downloaded file safe?"

```bash
sha256sum downloaded-file
python nigraan.py check <the long code it prints>
```

```text
EICAR test file (harmless, made for testing):
  HIGH 85   CIRCL hashlookup: Known malicious file (reported by malshare.com)

A file no database has seen:
  UNKNOWN   CIRCL hashlookup: File not in this database
```

**UNKNOWN does not mean safe.** A VirusTotal key gives far better answers about files.

### D. Which flaws do we patch first?

A vulnerability scanner reports a list of CVE numbers:

```text
HIGH         95   CVE-2021-44228    Apache Log4j2: exploited in real attacks
HIGH         95   CVE-2017-0144     Microsoft SMBv1: exploited in real attacks
NOT LISTED    0   CVE-2023-48795    Not on CISA's list of flaws being attacked now
NOT LISTED    0   CVE-2016-2183     Not on CISA's list of flaws being attacked now
```

**You would:** patch the HIGH ones today and the others on the normal schedule.

### E. Writing the incident ticket

In the web app, press **Copy report** and paste:

```text
Nigraan report, 2026-12-23 08:10:31 UTC
Indicator: hxxp://www[.]verification-protection-center[.]vercel[.]app (url)
Verdict: HIGH (risk 90/100), flagged by 2 of 3 source(s)
Action: Block the link and its domain, then find out who opened it.
Evidence:
 - OpenPhish [Flagged, 85]: Listed: Phishing page
 - Phishing Army [Flagged, 75]: The link's site is listed: Phishing domain
 - DNS [Context]: Points to 216.198.79.131, 64.29.17.131
 - Domain registry (RDAP) [No data]: Page on the free hosting platform vercel.app: anyone can create one, so age tells nothing
```

### F. Blocking at the network edge

```bash
python nigraan.py export --type ip        # for a firewall block list
python nigraan.py export --type domain    # for Pi-hole or a DNS filter
```

Review a list before you apply it. Public lists contain mistakes, and one wrong entry can block a real service.

---

## 2. Advantages

- **Free, and works with no API keys:** 10 live lists and 4 lookups from the first run. A free abuse.ch key adds 2 more lists.
- **Real data only.** There is no pretend demo mode.
- **Explains itself:** every verdict shows what each source said, plus an action.
- **Careful with privacy:** the lists are matched on your computer, private addresses are never sent, and suspicious links are never opened. Lookups do send what you check to outside services (with a VirusTotal key, that includes the whole link), so never paste a private link such as a password reset.
- **One engine, two faces:** a terminal tool for analysts and scripts, and a web app.
- **Light:** Python and three libraries, no database. The page's fonts are included.
- **Live:** lists re-download on their own schedule, and the open web page updates itself.
- **Sturdy:** a failing source does not stop the others, and offline it uses the last downloaded lists.
- **Tested:** 47 offline tests, plus 51 tests that drive the real terminal commands and 42 that drive the web app in Chromium and Firefox.

## 3. Disadvantages

- Misses most brand-new threats without extra keys (see Accuracy).
- More than half of its web-address catches come from "this domain is brand new", which can also flag an honest new website.
- A listed domain also covers every name under it, so one wrong entry spreads. In testing, `mail.vkontakte.ru` was flagged because `vkontakte.ru` is on a phishing list.
- Lists can be wrong or out of date.
- Needs about 270 MB of memory, mostly for the 149,000 phishing domains.
- The web app has no login, so keep it on your own computer.
- Some sources limit commercial use (DShield, URLhaus, ThreatFox and the public VirusTotal API, for example). Check each provider's terms before using Nigraan at a company.
- The scores are rules chosen by hand, not a trained or certified model.

## 4. What it can do

- Judge IPv4 addresses, links, domains, MD5 / SHA-1 / SHA-256 hashes and CVE numbers, one at a time or from a file.
- Accept indicators as they appear in mails and logs: defanged (`hxxp://`, `[.]`), with a port, without `http://`, as a number-only IP link, or with look-alike letters from another alphabet.
- Show what is on the live lists right now, with search and filters.
- Run a live monitor in the terminal (`watch`).
- Export IP and domain block lists, and CSV.
- Keep a history, copy a ticket-ready report, download JSON.
- Send scan results to Elasticsearch or a webhook (tested with a stand-in server, not yet a real SIEM).

## 5. What it cannot do

- It is **not** antivirus, a firewall or an intrusion detection system. It does not watch your computer or block anything by itself.
- It does not open, run or sandbox files and links, so it cannot discover a new threat from its behaviour.
- It cannot read whole emails or attachments.
- It does not handle IPv6 yet.
- It cannot promise something is safe. NOT LISTED only means none of its sources reports it.
- It cannot tell you who is behind an attack.

## 6. Accuracy

Measured with no API keys, against test data from sources Nigraan does not download.

| Test | Result |
|---|---|
| Attacking IPs, GreenSnow list (2,706 addresses) | **18%** caught |
| Attacking IPs, Binary Defense list (3,534 addresses) | **36%** caught |
| Phishing and malware domains reported by researchers (100) | **33%** caught |
| Phishing and malware links reported by researchers (100) | **30%** caught |
| New malware file hashes (100) | **0%** caught |
| Popular sites and links, well-known IPs, system programs (400) | **0** false alarms |
| Names under popular sites, such as `mail.…` (10,000, lists only) | **1** false alarm |

In this test false alarms were very rare, but it missed most new threats. So a HIGH deserves attention, and NOT LISTED is no reason to relax. The harmless items were very well-known ones, which is the easy case. Details are in [ACCURACY.md](ACCURACY.md); run `python tests/accuracy.py` to measure again. Expect the figures to move with the lists: a second run the same day caught 13% of GreenSnow, after that list had shrunk to about 1,700 addresses.

## 7. What to add in the future

In the order I would build them:

1. IPv6 support.
2. Email check: give it a `.eml` file and it judges every link and address inside.
3. Log watcher: follow a log file and alert as soon as a listed IP appears.
4. Your own allow list, to silence known false alarms.
5. Email or Telegram alerts when CISA adds a flaw in software you use.
6. Trend charts from a small SQLite history.
7. Login and HTTPS, so a team can share it.
8. Browser extension: right-click a link and ask Nigraan.
9. STIX/TAXII and MISP export.
10. A scoring model trained and tested on labelled data.

## 8. Putting it on your resume

> Built **Nigraan**, a Python threat intelligence tool (terminal and web) that checks IPs, links, domains, file hashes and CVEs against live threat feeds and enrichment APIs, with explainable risk scoring and automated tests; measured its detection rate on independent data.

Run it on your own machine first and read through `engine/`. An interviewer may ask how a verdict is reached and what the tool misses. Add "SIEM integration" only after you have sent results into your own Elasticsearch or Wazuh.
