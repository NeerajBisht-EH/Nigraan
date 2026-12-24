# Nigraan: test report

December 2026. Automated tests of the terminal app and the web app on real live data, without API keys.

## Result

Testing found real faults. Those listed below are fixed.

| Test suite | Before the fixes | Now |
|---|---|---|
| Offline tests (the engine, no internet) | 37 of 37 passed | 47 of 47 |
| Terminal, end to end (the real commands) | 28 of 49 passed | 51 of 51 |
| Web, end to end, in Chromium (with an accessibility scan) | 36 of 42 passed | 42 of 42 |
| Web, end to end, in Firefox | not run | 42 of 42, see the note at the end |

The 37 older offline tests all passed while these faults existed.

## Faults found and fixed

### Wrong answers, or nothing checked

| What happened | Now |
|---|---|
| `http://134744072/` (this is 8.8.8.8) was marked INTERNAL and never checked | Turned into the real address and checked |
| `secure-login.<listed phishing domain>` showed NOT LISTED (0 of 200 flagged) | Flagged (200 of 200) |
| `8.8.8.8:443`, `example.com.`, `example.com/login` and look-alike letters were refused | Accepted and checked |
| Saved ThreatFox entries still flagged things after the key was removed | Ignored without a key |

### Crashes and hangs

- Scanning a file saved as UTF-16 (Windows PowerShell does this) or containing odd bytes.
- `--out` pointing at a folder.
- `web --port 70000`.
- A damaged list cache.
- A typing mistake in a number in `.env`, such as `HTTP_TIMEOUT=ten`.
- Hand-made web requests: `limit=²`, a 5,000-digit limit and a garbled address crashed the request. `Content-Length: -1`, or a body that never arrives, left the server waiting with no time limit.

### Confusing behaviour

- `--json` output had a plain-text error mixed into it.
- `latest -n 0` printed a row, and a misspelt `--source` showed an empty table.
- An empty hash export did not say that a key is needed.
- Typing `check 8.8.8.8` at the prompt did not work.
- IPv6 addresses, network ranges and email addresses were refused without saying why.

### Web app

- Every page scrolled sideways on a 768 px tablet.
- "Sources" was partly off the edge of the menu on a 360 px phone.
- The logo link's screen-reader label did not match its visible text.
- With the server stopped it said "Failed to fetch". It now says to check the terminal.
- With 30 requests at once, some connections were reset (2 to 7 out of 900).

## Accuracy

| Test set | Before | Now |
|---|---|---|
| Attacking IPs, GreenSnow (about 2,700) | 18% caught | 18% |
| Attacking IPs, Binary Defense (3,534) | 37% | 36% |
| Phishing and malware domains (100) | 32% | 33% |
| Phishing and malware links (100) | 30% | 30% |
| Malware file hashes (100) | 0% | 0% |
| False alarms: popular sites, IPs, system programs (400) | 0 | 0 |
| False alarms: names under popular sites, such as `mail.…` (10,000) | not measured | 1 |

**The fixes did not improve detection on this data.** The small differences come from lists and samples changing between runs. Run on the same 1,367 reported domains and links, old and new matching caught exactly the same ones from the lists (40 domains, 75 links).

38 of the 63 domain and link catches rest only on the domain being newly registered. Details are in [ACCURACY.md](ACCURACY.md).

### One trade-off to know

A listed domain now covers the names under it. That closes an easy trick (putting `login.` in front of a known bad domain), but it also spreads a list's mistakes: `mail.vkontakte.ru` was flagged because `vkontakte.ru` is on Phishing Army. To undo it, remove the block marked "a listed domain also covers the names under it" in `engine/lookups.py`.

## Where no faults were found

- Known answers: the EICAR test file, known flaws and listed entries.
- Hostile text stays plain text. No script ran, and there were no browser or content-security errors.
- Files outside the web folder stay private, and other host names are refused by the local server.
- Wrong keys are reported and never printed.
- Offline use with older lists.
- Copying a report, JSON and CSV downloads, keyboard-only use, reduced motion.
- Sending results to a stand-in SIEM and webhook.
- 100 addresses scanned in 6 to 9 seconds.

## Clean install

I unzipped a fresh copy, made a new Python environment with no saved lists, and tried the commands in the README and guide. The install, terminal commands and web app worked. There the offline tests passed 45 of 45, the terminal tests 51 of 51, the web tests in Chromium 42 of 42, and the accuracy script ran to the end.

A new user would have hit three gaps, now fixed:

- `git commit` fails until Git has a name and email. The guide now sets them, and says that `git push` needs a token.
- After the optional Elasticsearch setup, `git add .` would have committed part of its folder. `.gitignore` now leaves the folder out. Its password file was already excluded.
- The README's Firefox line did not say to run `playwright install firefox` first.

Accuracy moved between runs: GreenSnow came out at 13%, not 18%, after the list had shrunk from about 2,700 to 1,700 addresses.

Not tried there: the Firefox tests, `git push` and the Elasticsearch installer.

## Found on Kali, fixed

A run on Kali found a real fault: SANS DShield stopped answering on the plain address it had always used and returned an empty list, so two web tests failed (40 of 42) while everything else passed. The same 100 addresses were still available when the date was written into the address, so Nigraan now falls back to asking for today's and yesterday's date. Two offline tests cover that fallback, taking this suite to 47.

After the fix: 47 of 47 offline, 51 of 51 terminal, 42 of 42 web in Chromium. Re-running those also showed the browser suite wants the machine to itself: with the web dashboard open behind it, one test timed out twice, and passed as soon as the dashboard was closed.

## What it still misses

- New malware files, without keys.
- Most brand-new threats.
- IPv6 addresses.
- A look-alike name is checked, but nothing warns you that it imitates a brand.

## Not tested

- Real VirusTotal, AbuseIPDB, abuse.ch or MISP keys.
- A real Elasticsearch or webhook service.
- Your Kali machine, Windows, macOS, Safari and real phones (screen sizes were simulated).
- Running for days, or heavy load.
- A security audit beyond the checks above.

## Mistakes in my tests

Some failures were my tests' fault, not Nigraan's: a colour check expected the wrong colour mode, a table header was counted as a row, and a search check looked before the results had arrived. A fourth, a helper that looked for a hidden search box, had been hiding the tablet fault. In Firefox, a browser privacy warning caused by the test itself is now ignored in one test.

## Note on Firefox

The tests ran on a machine with 2 GB of memory. Firefox hung while a second copy of Nigraan was also running, and one page load timed out in a later full run. That test then passed five times alone, and the next full run passed 42 of 42 with only 90 MB to spare. Low memory is the likely cause, but I have not proved it.

## Run the tests again

See "Development" in [README.md](README.md).
