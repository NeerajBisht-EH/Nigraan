# How accurate is Nigraan?

Measured on 23 December 2026 with no API keys (the default install). Lists online: OpenPhish, Phishing Army, Feodo Tracker, Spamhaus DROP, blocklist.de, Emerging Threats, CINS Army, SANS DShield, Tor exit nodes, CISA KEV.

The test data comes from sources Nigraan does not download. The same threat can still appear in both; that overlap is what coverage means.

## Threats it should catch

| Test set | Tested | Caught (HIGH or MEDIUM) | Weak signal (LOW) | Missed |
|---|---|---|---|---|
| Attacking IPs, GreenSnow (whole list) | 2706 | **18%** (487) | 1% | 81% |
| Attacking IPs, Binary Defense (whole list) | 3534 | **36%** (1274) | 0% | 64% |
| Phishing and malware domains (researcher reports) | 100 | **33%** (33) | 7% | 60% |
| Phishing and malware links (researcher reports) | 100 | **30%** (30) | 9% | 61% |
| Malware file hashes (researcher reports) | 100 | **0%** (0) | 0% | 100% |

## Harmless things it should leave alone

| Test set | Tested | False alarms (HIGH or MEDIUM) | Weak signal (LOW) |
|---|---|---|---|
| Popular domains (Tranco top list) | 100 | **0%** (0) | 0% |
| Popular home-page links | 100 | **0%** (0) | 0% |
| Legitimate IPs (DNS resolvers, big sites) | 100 | **0%** (0) | 0% |
| Ordinary system programs (this computer) | 100 | **0%** (0) | 0% |
| Names under popular sites, such as mail.… (lists only) | 10000 | **0%** (1) | 0% |

Attacking IPs and the names under popular sites are matched against the downloaded lists only, so that thousands can be tested (for attacking IPs, Shodan added nothing in a 200-address trial).

**Worth knowing:** 38 of the 63 domains and links caught were caught *only* because the domain was brand new. That is a rule of thumb, not proof, and it can also flag a new, honest website.

## Which source did the catching

| Source | Caught threats it flagged |
|---|---|
| CINS Army | 899 |
| blocklist.de | 580 |
| Spamhaus DROP | 385 |
| Emerging Threats | 201 |
| Domain registry (RDAP) | 44 |
| SANS DShield | 17 |
| Phishing Army | 13 |
| DNS | 7 |

## False alarms in this run

- `mail[.]vkontakte[.]ru` (HIGH): Phishing Army: It sits under the listed domain vkontakte.ru: Phishing domain

## Lookups that failed during the run

None.

## How to read these numbers

- They describe one day. Lists change hourly, so run the test again before you quote a figure.
- The harmless set is very popular sites and standard programs, which is the easy case. Small or unusual sites may get more false alarms.
- The threat sets are reports from other people. A few may be wrong or already cleaned up.
- A miss means no source knew about it yet. That is why NOT LISTED never means safe.
- The risk scores are sensible rules chosen by hand, not a trained or certified model.
