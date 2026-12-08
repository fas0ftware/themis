"""themis: what happened on this laptop that you should know about.

    themis                     scan new journal entries (the first run learns the last 30 days)
    themis scan --save         ... and write the status file Olympos reads
    themis report --hours 72   events of the last 72 hours
    themis known usb           USB devices seen so far
    themis trust "Receiver" "my mouse"   give a seen USB device a name and trust it
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from pathlib import Path

from . import __version__, alerts, engine, status
from .journal import JournalError
from .rules import SEVERITIES
from .store import Store, default_path

KINDS = {"auth_failure", "sudo_failed", "sudo_not_allowed", "ssh_failure", "ssh_login", "brute_force",
         "usb_new", "usb_keyboard", "usb_lookalike", "new_service", "new_listener"}
COLORS = {"info": "2", "low": "32", "medium": "33", "high": "31", "critical": "1;31"}


def paint(text: str, sev: str, on: bool) -> str:
    return f"\033[{COLORS[sev]}m{text}\033[0m" if on else text


def when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def print_events(events: list[dict], color: bool) -> None:
    if not events:
        print("Nothing to report.")
        return
    for e in sorted(events, key=lambda e: e["ts"]):
        sev = e["severity"]
        print(f"{when(e['ts'])}  {paint(sev.ljust(8), sev, color)} {e['message']}")


def cmd_scan(args, store: Store) -> int:
    try:
        r = engine.scan(store)
    except JournalError as exc:
        print(f"themis: {exc}", file=sys.stderr)
        return 2
    if r.baseline:
        print(f"First run: read {r.entries} journal entries from the last 30 days and learned "
              f"{r.learned_usb} USB device(s), {r.learned_units} service(s) and {r.learned_ports} listening port(s); "
              "from now on, new ones are reported.")
    elif not args.quiet:
        print(f"Read {r.entries} new journal entries, {len(r.events)} event(s)"
              + (f", {r.ignored} ignored by your rules" if r.ignored else "") + ".")
    if not args.quiet:
        print_events([{"ts": f.ts, "severity": f.severity, "message": f.message} for f in r.events
                      if f.severity != "info"], args.color)
    url = args.ntfy or os.environ.get("THEMIS_NTFY_URL", "").strip()
    if url:
        if not alerts.valid_url(url):
            print("themis: the ntfy address must be an http(s) URL", file=sys.stderr)
            return 2
        due = store.unalerted(args.alert_min)
        store.mark_alerted(alerts.send(url, due, socket.gethostname()))
    if args.save is not None:
        status.save(status.build(store), Path(args.save) if args.save else status.default_path())
    return 0


def cmd_report(args, store: Store) -> int:
    events = store.events(since=time.time() - args.hours * 3600, min_severity=args.min)
    if args.json:
        print(json.dumps(events, indent=2))
        return 0
    print(f"Themis {__version__} · last {args.hours:g} h · {args.min} and above")
    print_events(events, args.color)
    return 0


def cmd_ignore(args, store: Store) -> int:
    if args.action == "add":
        if args.kind != "*" and args.kind not in KINDS:
            print(f"themis: unknown kind {args.kind!r}; one of: {', '.join(sorted(KINDS))} or *", file=sys.stderr)
            return 2
        rid = store.add_ignore(args.kind, args.match)
        print(f"rule {rid}: {args.kind} events" + (f" mentioning {args.match!r}" if args.match else "")
              + " are kept as info and never pushed")
    elif args.action == "remove":
        if not store.remove_ignore(args.id):
            print(f"themis: no rule {args.id}", file=sys.stderr)
            return 1
        print(f"rule {args.id} removed")
    else:
        rules = store.ignores()
        for r in rules:
            print(f"{r['id']:>3}  {r['kind']:<16} {r['match'] or '(any)'}")
        if not rules:
            print("No ignore rules.")
    return 0


def cmd_known(args, store: Store) -> int:
    if args.what == "usb":
        rows = store.usb_devices()
        for r in rows:
            mark = f"trusted as \"{r['name']}\"" if r["name"] else ""
            print(f"{when(r['first_seen'])}  {r['label'] or r['key']}  [{r['key']}]  {mark}".rstrip())
        print(f"{len(rows)} usb, {sum(1 for r in rows if r['name'])} trusted")
        return 0
    kind = {"services": "unit", "ports": "port"}[args.what]
    rows = store.known(kind)
    for r in rows:
        print(f"{when(r['first_seen'])}  {r['label'] or r['key']}")
    print(f"{len(rows)} {args.what}")
    return 0


def find_usb(store: Store, text: str) -> list[dict]:
    """Seen USB devices whose key is `text`, or whose key or label contains it (case ignored)."""
    devices = store.usb_devices()
    exact = [d for d in devices if d["key"] == text]
    low = text.lower()
    return exact or [d for d in devices if low in d["key"].lower() or low in d["label"].lower()
                     or (d["name"] and low in d["name"].lower())]


def cmd_trust(args, store: Store) -> int:
    if args.list:
        names = store.usb_devices()
        rows = [d for d in names if d["name"]]
        for d in rows:
            print(f"{d['name']:<24} {d['label']}  [{d['key']}]")
        if not rows:
            print("No trusted USB devices. Trust one with: themis trust TEXT NAME (see themis known usb)")
        return 0
    if not args.device:
        print("themis: which device? give part of its name or key (see themis known usb)", file=sys.stderr)
        return 2
    hits = find_usb(store, args.device)
    if len(hits) != 1:
        print(f"themis: {len(hits)} seen USB devices match {args.device!r}; "
              + ("give more of the name or the key in brackets:" if hits else "see themis known usb"),
              file=sys.stderr)
        for d in hits:
            print(f"  {d['label']}  [{d['key']}]", file=sys.stderr)
        return 1
    d = hits[0]
    if args.remove:
        store.untrust(d["key"])
        print(f"no longer trusted: {d['label']}")
        return 0
    name = " ".join((args.name or d["label"]).split())[:48]
    store.trust(d["key"], name)
    print(f"trusted as \"{name}\": {d['label']}. A new device with the same ids but another serial number "
          "is now reported.")
    return 0


def cmd_demo(args, _store) -> int:
    from .demo import fill
    store = Store(":memory:")
    fill(store)
    if args.json:
        print(json.dumps(status.build(store), indent=2))
        return 0
    print("Themis demo (fictional events)")
    print_events(store.events(min_severity="low"), args.color)
    return 0


def main(argv=None) -> int:
    def common(top: bool) -> argparse.ArgumentParser:
        # Accepted before and after the subcommand; the subcommand's copy never overrides the top one.
        c = argparse.ArgumentParser(add_help=False)
        c.add_argument("--db", help="state database", default=(os.environ.get("THEMIS_DB") or str(default_path()))
                       if top else argparse.SUPPRESS)
        c.add_argument("--no-color", dest="color", action="store_false",
                       default=sys.stdout.isatty() if top else argparse.SUPPRESS)
        return c

    p = argparse.ArgumentParser(prog="themis", description=__doc__.split("\n\n")[0], parents=[common(True)])
    p.add_argument("--version", action="version", version=f"themis {__version__}")
    sub = p.add_subparsers(dest="cmd")
    sc = sub.add_parser("scan", help="read new journal entries (default)", parents=[common(False)])
    for target in (p, sc):  # `themis --save` works like `themis scan --save`
        target.add_argument("--save", nargs="?", const="", default=None, metavar="PATH",
                            help=f"write the status file (default {status.default_path()})")
        target.add_argument("--ntfy", default="", help="ntfy topic URL (or THEMIS_NTFY_URL)")
        target.add_argument("--alert-min", choices=SEVERITIES,
                            default=os.environ.get("THEMIS_ALERT_MIN", "medium"), help="lowest severity pushed")
        target.add_argument("-q", "--quiet", action="store_true", help="print nothing unless there is an error")
    rp = sub.add_parser("report", help="show stored events", parents=[common(False)])
    rp.add_argument("--hours", type=float, default=24)
    rp.add_argument("--min", choices=SEVERITIES, default="low")
    rp.add_argument("--json", action="store_true")
    kn = sub.add_parser("known", help="list what has been seen before", parents=[common(False)])
    kn.add_argument("what", choices=("usb", "services", "ports"))
    tr = sub.add_parser("trust", help="name a seen USB device and trust it", parents=[common(False)])
    tr.add_argument("device", nargs="?", help="part of its name or its key (from themis known usb)")
    tr.add_argument("name", nargs="?", help="your name for it (default: its own)")
    tr.add_argument("--remove", action="store_true", help="stop trusting it")
    tr.add_argument("--list", action="store_true", help="list trusted devices")
    ig = sub.add_parser("ignore", help="keep matching events as info, never pushed", parents=[common(False)])
    igs = ig.add_subparsers(dest="action")
    ia = igs.add_parser("add", parents=[common(False)])
    ia.add_argument("kind", help="event kind (e.g. auth_failure, new_listener) or *")
    ia.add_argument("match", nargs="?", default="", help="only events whose source or text contains this")
    ir = igs.add_parser("remove", parents=[common(False)])
    ir.add_argument("id", type=int)
    igs.add_parser("list", parents=[common(False)])
    wb = sub.add_parser("web", help="a read-only page on 127.0.0.1", parents=[common(False)])
    wb.add_argument("--port", type=int, default=8093)
    dm = sub.add_parser("demo", help="show a report of fictional events", parents=[common(False)])
    dm.add_argument("--json", action="store_true", help="the status file Olympos would read")
    args = p.parse_args(argv)
    if args.alert_min not in SEVERITIES:
        p.error("THEMIS_ALERT_MIN must be one of " + ", ".join(SEVERITIES))
    if args.cmd == "demo":
        return cmd_demo(args, None)
    if args.cmd == "web":
        from .web import serve
        Store(args.db)   # create it if this is the first run
        srv = serve(args.db, args.port)
        print(f"Themis on http://127.0.0.1:{srv.server_address[1]}/", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    store = Store(args.db)
    return {"report": cmd_report, "known": cmd_known, "ignore": cmd_ignore, "trust": cmd_trust}.get(args.cmd, cmd_scan)(args, store)


if __name__ == "__main__":
    sys.exit(main())
