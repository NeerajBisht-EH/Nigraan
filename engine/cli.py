"""Nigraan's terminal interface."""
import argparse
import json
import sys
import time
import webbrowser
from collections import Counter
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from . import config, server, siem
from .feeds import FEEDS, FeedStore
from .investigate import Investigator, save_history
from .iocs import load_iocs, why_not

console = Console()
PINK, BLUE, ROSE, AMBER, MINT = "#F4A6C0", "#8DB4F7", "#F0628F", "#F2B866", "#7FC8A9"
COLORS = {"HIGH": ROSE, "MEDIUM": AMBER, "LOW": BLUE, "NOT LISTED": "#CBD5E1",
          "UNKNOWN": "grey62", "INTERNAL": "#D6C6F2"}
BADGES = {"HIGH": "bold white on #B4234F", "MEDIUM": "bold black on #F2B866",
          "LOW": "bold black on #A9C7F7", "NOT LISTED": "bold black on #CBD5E1",
          "UNKNOWN": "bold white on #6B7280", "INTERNAL": "bold black on #D6C6F2"}
MARKS = {"listed": ("●", ROSE), "clean": ("✓", MINT), "info": ("○", BLUE),
         "unknown": ("?", "grey62"), "error": ("!", AMBER), "skipped": ("–", "grey62")}
LOGO = (
    "███╗   ██╗██╗ ██████╗ ██████╗  █████╗  █████╗ ███╗   ██╗",
    "████╗  ██║██║██╔════╝ ██╔══██╗██╔══██╗██╔══██╗████╗  ██║",
    "██╔██╗ ██║██║██║  ███╗██████╔╝███████║███████║██╔██╗ ██║",
    "██║╚██╗██║██║██║   ██║██╔══██╗██╔══██║██╔══██║██║╚██╗██║",
    "██║ ╚████║██║╚██████╔╝██║  ██║██║  ██║██║  ██║██║ ╚████║",
    "╚═╝  ╚═══╝╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝",
)


def gradient(line):
    """Pink to blue, left to right."""
    text = Text()
    for i, char in enumerate(line):
        share = min(1, i / len(LOGO[0]))
        rgb = (round(a + (b - a) * share) for a, b in zip((244, 166, 192), (127, 167, 240)))
        text.append(char, style="#{:02x}{:02x}{:02x}".format(*rgb))
    return text


def banner(store=None):
    console.print()
    for line in LOGO if console.width >= 62 else ("◉  N I G R A A N",):
        console.print(gradient("  " + line))
    console.print(Text("  the one who keeps watch · live threat intelligence", style="italic grey70"))
    if store:
        status = store.status()
        live = sum(s["state"] == "online" for s in status)
        total = sum(s["count"] for s in status)
        console.print(Text(f"  {live} live lists · {total:,} entries", style=BLUE))
    console.print()


def progress_bar():
    return Progress(SpinnerColumn(style=PINK), TextColumn("{task.description}"),
                    BarColumn(complete_style=BLUE, finished_style=BLUE), MofNCompleteColumn(),
                    console=console, transient=True)


def ago(timestamp):
    if not timestamp:
        return "never"
    seconds = int(time.time() - timestamp)
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} h ago"


def refresh(store, force=False, quiet=False):
    """Download whichever lists are due."""
    due = sum(store.enabled(f) and (force or store.due(f, time.time()))
              for f in store.feeds.values())
    if not due:
        return
    if quiet:
        store.refresh(force)
        return
    failed = []
    with progress_bar() as progress:
        task = progress.add_task("Updating live lists", total=due)

        def done(feed, items, error):
            progress.advance(task)
            if error:
                failed.append(f"{feed.name} ({error})")

        store.refresh(force, done)
    if failed:
        console.print(Text(f"  Could not update {', '.join(failed)}. Using older copies where they exist.",
                           style=AMBER))


def score_bar(score, width=20):
    filled = round(score / 100 * width)
    bar = Text("█" * filled, style=ROSE if score >= 70 else AMBER if score >= 40 else BLUE)
    bar.append("░" * (width - filled), style="grey37")
    return bar


def show_report(report, details=False):
    head = Text()
    head.append(f" {report['verdict']} ", style=BADGES[report["verdict"]])
    head.append(f"  risk {report['risk_score']}/100  ", style="bold")
    head.append_text(score_bar(report["risk_score"]))
    if report["answered"]:
        plural = "s" if report["answered"] > 1 else ""
        head.append(f"  flagged by {report['flagged']} of {report['answered']} source{plural}",
                    style="grey70")
    table = Table(box=box.SIMPLE, header_style="grey62", pad_edge=False, expand=True)
    table.add_column("", width=1)
    table.add_column("Source", max_width=22)
    table.add_column("Score", justify="right", width=5)
    table.add_column("What it says", ratio=1, overflow="fold")
    for found in report["findings"]:
        mark, color = MARKS[found["status"]]
        text = Text(found["summary"])
        if details:
            for name, value in found["details"].items():
                value = ", ".join(value) if isinstance(value, list) else value
                text.append(f"\n{name.replace('_', ' ')}: {value}", style="grey62")
        table.add_row(Text(mark, style=color), found["source"], str(found["score"] or ""), text)
    console.print(Panel(Group(head, Text(report["advice"], style="italic"), table),
                        title=Text(report["defanged"], style="bold"), title_align="left",
                        subtitle=report["ioc_type"], subtitle_align="right",
                        border_style=PINK if report["risk_score"] >= 40 else BLUE,
                        padding=(0, 1)))


def show_feeds(store):
    table = Table(box=box.ROUNDED, border_style=BLUE, header_style=f"bold {PINK}")
    for name, options in (("", {}), ("Source", {"no_wrap": True}), ("Entries", {"justify": "right"}),
                          ("Updated", {"no_wrap": True}), ("What it lists", {})):
        table.add_column(name, **options)
    dots = {"online": ("●", MINT), "error": ("●", AMBER),
            "needs-key": ("○", "grey50"), "waiting": ("○", "grey50")}
    for feed in store.status():
        mark, color = dots[feed["state"]]
        updated = {"needs-key": "needs a free key", "error": feed["error"]}.get(
            feed["state"], ago(feed["updated"]))
        table.add_row(Text(mark, style=color), feed["name"],
                      f"{feed['count']:,}" if feed["count"] else "–", updated, feed["meaning"])
    console.print(table)
    if not config.ABUSECH_AUTH_KEY:
        console.print(Text("  Put a free ABUSECH_AUTH_KEY in .env to add URLhaus and ThreatFox "
                           "(https://auth.abuse.ch/)", style="grey62"))


def newest_table(store, limit, source="", kind="", since=None):
    table = Table(box=box.ROUNDED, border_style=BLUE, header_style=f"bold {PINK}", expand=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Indicator", ratio=3, no_wrap=True, overflow="ellipsis")
    table.add_column("What it means", ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column("Listed", no_wrap=True)
    shown = 0
    for key, entry in server.filtered(store, source, kind):
        if key == "tor" and source != "tor":
            continue
        line = server.row(store, key, entry)
        fresh = since is not None and entry["added"] > since
        table.add_row(line["feed"], line["type"], Text(line["shown"]), Text(line["label"]),
                      "NEW" if fresh else Text(line["seen"]), style=f"bold {PINK}" if fresh else None)
        shown += 1
        if shown >= limit:
            break
    return table


def save(path, text):
    """Write an output file. Explains, instead of crashing, when that is not possible."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        console.print(Text(f"  Cannot write {path} ({exc.strerror}). Give --out a file name.",
                           style=AMBER))
        return False
    return True


# ---------- commands ----------

def cmd_check(args, store, investigator):
    refresh(store, quiet=args.json)
    status = 0
    for text in args.indicator:
        if args.json:
            report = investigator.investigate(text)
        else:
            with console.status("Asking the sources…", spinner_style=PINK):
                report = investigator.investigate(text)
        if report is None:
            shown = text if len(text) <= 80 else text[:77] + "..."
            message = f"{shown}: {why_not(text)}"
            if args.json:
                print(message, file=sys.stderr)  # keep the JSON output clean
            else:
                console.print(Text(message, style=AMBER))
            status = 1
            continue
        save_history(report)
        if args.json:
            print(json.dumps(report))
        else:
            show_report(report, args.details)
    return status


def cmd_scan(args, store, investigator):
    path = Path(args.file)
    if not path.is_file():
        console.print(Text(f"File not found: {path}", style=AMBER))
        return 1
    if Path(args.out).is_dir():  # say so now, not after a long scan
        console.print(Text(f"--out is a folder: {args.out}. Give it a file name.", style=AMBER))
        return 1
    try:
        values = load_iocs(path)
    except OSError as exc:
        console.print(Text(f"Cannot read {path} ({exc.strerror})", style=AMBER))
        return 1
    if not values:
        console.print(Text(f"No indicators in {path}", style=AMBER))
        return 1
    banner()
    refresh(store)
    reports, unknown = [], []
    with progress_bar() as progress:
        task = progress.add_task("Scanning", total=len(values))
        for value in values:
            report = investigator.investigate(value)
            if report:
                reports.append(report)
                save_history(report)
            else:
                unknown.append(value)
            progress.advance(task)

    table = Table(box=box.ROUNDED, border_style=BLUE, header_style=f"bold {PINK}", expand=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Risk", justify="right")
    table.add_column("Indicator", ratio=1, overflow="fold", min_width=34)
    table.add_column("Main reason", ratio=1, overflow="fold")
    for report in sorted(reports, key=lambda r: -r["risk_score"]):
        best = max(report["findings"], key=lambda f: (f["status"] == "listed", f["score"] or 0))
        table.add_row(Text(f" {report['verdict']} ", style=BADGES[report["verdict"]]),
                      str(report["risk_score"]), Text(report["defanged"]),
                      Text(f"{best['source']}: {best['summary']}"))
    console.print(table)

    counts = Counter(r["verdict"] for r in reports)
    largest = max(counts.values(), default=1)
    for verdict, color in COLORS.items():
        if counts[verdict]:
            line = Text(f"  {verdict:<11} ")
            line.append("█" * max(1, round(counts[verdict] / largest * 30)), style=color)
            line.append(f" {counts[verdict]}")
            console.print(line)
    if unknown:
        console.print(Text(f"  Skipped (not an indicator): {', '.join(unknown)}", style=AMBER))

    out = Path(args.out)
    status = 0
    if save(out, "".join(json.dumps(r) + "\n" for r in reports)):
        console.print(Text(f"\n  Full report saved to {out}", style=BLUE))
    else:
        status = 1

    for wanted, push in ((args.elastic, siem.push_elastic), (args.webhook, siem.push_webhook)):
        if wanted:
            ok, message = push(reports)
            console.print(Text(f"  {message}", style=MINT if ok else AMBER))
            status = status if ok else 2
    return status


def cmd_feeds(args, store, investigator):
    refresh(store, force=args.force)
    show_feeds(store)
    return 0


def cmd_latest(args, store, investigator):
    refresh(store)
    if args.source and not store.enabled(store.feeds[args.source]):
        console.print(Text(f"  {store.feeds[args.source].name} needs a free abuse.ch key: "
                           "put ABUSECH_AUTH_KEY in .env", style=AMBER))
        return 1
    console.print(newest_table(store, args.number, args.source or "", args.type))
    return 0


def cmd_watch(args, store, investigator):
    refresh(store)
    store.start()
    started = time.time()

    def screen():
        status = store.status()
        live = sum(s["state"] == "online" for s in status)
        newest = max((s["updated"] for s in status), default=0)
        head = gradient("  ◉ NIGRAAN WATCH")
        head.append(f"   {live} lists · {sum(s['count'] for s in status):,} entries · "
                    f"last update {ago(newest)} · Ctrl+C to stop", style="grey70")
        return Group(head, newest_table(store, max(5, console.height - 6), since=started))

    with Live(screen(), console=console, screen=True, auto_refresh=False) as live:
        try:
            while True:
                time.sleep(2)
                live.update(screen(), refresh=True)
        except KeyboardInterrupt:
            pass
    return 0


def cmd_export(args, store, investigator):
    refresh(store)
    text = server.export(store, args.format, args.type)
    out = Path(args.out or f"output/nigraan-{args.type}.{args.format}")
    if not save(out, text):
        return 1
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    count = len(lines) - (args.format == "csv")
    console.print(Text(f"  {count:,} {args.type} indicators saved to {out}", style=BLUE))
    if not count and args.type == "hash" and not config.ABUSECH_AUTH_KEY:
        console.print(Text("  File hashes come from URLhaus and ThreatFox, which need a free "
                           "abuse.ch key (ABUSECH_AUTH_KEY in .env).", style=AMBER))
    console.print(Text("  Review before you block: public lists can contain mistakes.",
                       style="grey62"))
    return 0


def cmd_web(args, store, investigator):
    try:
        httpd = server.create_server(store, Investigator(store, vt_max_wait=3),
                                     args.host, args.port)
    except OSError as exc:
        console.print(Text(f"Cannot use port {args.port} on {args.host} ({exc.strerror}). "
                           f"Try: python nigraan.py web --port {args.port + 1}", style=AMBER))
        return 1
    banner()
    store.start()
    shown = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
    url = f"http://{shown}:{args.port}"
    console.print(Panel(Text.assemble("Web dashboard  ", (url, f"bold {BLUE}"),
                                      "\nLive lists refresh by themselves. Stop with Ctrl+C."),
                        border_style=PINK, expand=False))
    if args.open:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        console.print("\n  Stopped.")
    return 0


HELP = """  Paste an IP, domain, link, file hash or CVE number to investigate it.
  details   show or hide the extra facts from each source
  latest    entries on the live lists, new arrivals first
  feeds     which lists are online
  quit      leave"""


def cmd_shell(args, store, investigator):
    refresh(store)
    banner(store)
    console.print(Text(HELP, style="grey70"))
    details = False
    while True:
        try:
            text = console.input(f"\n[bold {PINK}]nigraan[/] [{BLUE}]❯[/] ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        command = text.lower()
        words = text.split(maxsplit=1)
        if len(words) == 2 and words[0].lower() == "check":
            text = words[1]  # "check 8.8.8.8", as on the command line
        if command in ("quit", "exit", "q"):
            break
        if not text:
            continue
        if command == "help":
            console.print(Text(HELP, style="grey70"))
        elif command == "details":
            details = not details
            console.print(Text(f"  Details {'on' if details else 'off'}", style="grey70"))
        elif command == "feeds":
            show_feeds(store)
        elif command == "latest":
            refresh(store)
            console.print(newest_table(store, 15))
        else:
            args.indicator, args.json, args.details = [text], False, details
            cmd_check(args, store, investigator)
    console.print(Text("\n  Stay watchful.", style=PINK))
    return 0


def count(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def port_number(text):
    number = int(text)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("choose a port from 1 to 65535")
    return number


def list_name(text):
    names = [feed.key for feed in FEEDS]
    if text.lower() not in names:
        raise argparse.ArgumentTypeError(f"no list called '{text}'. Choose from: {', '.join(names)}")
    return text.lower()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python nigraan.py",
        description="Nigraan: live threat intelligence. Run with no command for the "
                    "interactive prompt.")
    commands = parser.add_subparsers(dest="command", metavar="command")

    check = commands.add_parser("check", help="investigate one or more indicators")
    check.add_argument("indicator", nargs="+", help="IP, domain, link, file hash or CVE")
    check.add_argument("-d", "--details", action="store_true", help="show all facts")
    check.add_argument("--json", action="store_true", help="machine-readable output")
    check.set_defaults(run=cmd_check)

    scan = commands.add_parser("scan", help="investigate every indicator in a file")
    scan.add_argument("file", help="text file, one indicator per line")
    scan.add_argument("--out", default="output/scan.jsonl", help="where to save the report")
    scan.add_argument("--elastic", action="store_true", help="also send to Elasticsearch")
    scan.add_argument("--webhook", action="store_true", help="also send to a webhook")
    scan.set_defaults(run=cmd_scan)

    feeds = commands.add_parser("feeds", help="show the live lists and their status")
    feeds.add_argument("--force", action="store_true", help="download every list again now")
    feeds.set_defaults(run=cmd_feeds)

    latest = commands.add_parser("latest", help="entries on the live lists, new arrivals first")
    latest.add_argument("-n", "--number", type=count, default=20)
    latest.add_argument("--source", type=list_name,
                        help="one list, e.g. openphish or kev")
    latest.add_argument("--type", default="", choices=["", *server.KINDS])
    latest.set_defaults(run=cmd_latest)

    watch = commands.add_parser("watch", help="live full-screen monitor")
    watch.set_defaults(run=cmd_watch)

    export = commands.add_parser("export", help="save a blocklist or spreadsheet")
    export.add_argument("--type", default="ip", choices=list(server.KINDS))
    export.add_argument("--format", default="txt", choices=["txt", "csv"])
    export.add_argument("--out", help="output file")
    export.set_defaults(run=cmd_export)

    web = commands.add_parser("web", help="start the web dashboard")
    web.add_argument("--host", default="127.0.0.1",
                     help="0.0.0.0 lets other computers on your network open it")
    web.add_argument("--port", type=port_number, default=8050)
    web.add_argument("--open", action="store_true", help="open the browser")
    web.set_defaults(run=cmd_web)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    store = FeedStore()
    run = getattr(args, "run", cmd_shell)
    try:
        return run(args, store, Investigator(store))
    except KeyboardInterrupt:
        console.print("\n  Stopped.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
