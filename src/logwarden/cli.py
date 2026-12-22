"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .analyst import ACTIONS, OllamaModel, triage
from .breach import Risk, assess, report
from .detect import Detector
from .evaluate import evaluate_detections, evaluate_guard, red_team, train_behaviour
from .feeds import load_epss, load_inventory, load_kev, match_exposures
from .models import Event
from .privacy import Pseudonymiser, load_or_create_key
from .server import LiveLab, make_server
from .simulate import scenario_day
from .store import Store


def _open(args: argparse.Namespace) -> tuple[Store, Pseudonymiser]:
    key = Pseudonymiser(load_or_create_key(args.data / "keys" / "pseudonym.key"))
    args.store = Store(args.data / "logwarden.db")  # closed by main()
    return args.store, key


def _print(value: object) -> None:
    print(json.dumps(value, indent=2, default=str))


def cmd_live(args: argparse.Namespace) -> int:
    store, key = _open(args)
    model = OllamaModel(args.model) if args.model else None
    print("Training the behaviour model...")
    lab = LiveLab(store, key, model, online=not args.offline)
    server = make_server(lab, args.port)
    threading.Thread(target=lab.feed_loop, daemon=True).start()
    threading.Thread(target=lab.replay, args=(int(time.time()), args.delay), daemon=True).start()
    print(f"Dashboard: http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    store, key = _open(args)
    today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    detector = Detector(train_behaviour(start=today, key=key))
    model = OllamaModel(args.model) if args.model else None
    for item in scenario_day(args.seed, today):
        event = key.apply(item.event)
        store.add_event(event)
        for alert in detector.process(event):
            store.add_alert(alert)
            result = triage(alert, store.get_events(alert.evidence), model)
            print(f"[{alert.severity.name:8}] {alert.alert_id} {alert.rule_id} {alert.title}")
            print(f"           {alert.explanation}")
            print(f"           {result.source}: {result.verdict}; suggested: ", end="")
            print(", ".join(ACTIONS[a] for a in result.actions))
    _print(store.counts())
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    store, key = _open(args)
    events = [Event.from_dict(json.loads(x)) for x in args.file.read_text("utf-8").splitlines()]
    detector, alerts = Detector(), 0
    for raw in sorted(events, key=lambda e: e.ts):
        event = key.apply(raw)
        store.add_event(event)
        for alert in detector.process(event):
            store.add_alert(alert)
            alerts += 1
            print(f"[{alert.severity.name}] {alert.alert_id} {alert.title}")
    print(f"{len(events)} events ingested, {alerts} alerts raised")
    return 0


def cmd_kev(args: argparse.Namespace) -> int:
    catalogue = load_kev(fetch=None) if args.offline else load_kev()
    inventory = load_inventory(args.inventory.read_text("utf-8") if args.inventory else None)
    matches = match_exposures(catalogue, inventory)[: args.limit]
    if not args.offline:
        epss = load_epss(e.vulnerability.cve for e in matches)
        matches = match_exposures(catalogue, inventory, epss)[: args.limit]
    status = "LIVE" if catalogue.live else "OFFLINE SNAPSHOT"
    print(f"{status}: {catalogue.source}\nReleased {catalogue.released}\n")
    for e in sorted(matches, key=lambda m: m.priority, reverse=True):
        chance = f"{e.epss:.0%}" if e.epss is not None else "n/a"
        print(
            f"{e.priority:3}  {e.vulnerability.cve:17} {e.asset:12} added {e.vulnerability.added} "
            f"patch by {e.patch_by}  EPSS {chance:>4}  {e.vulnerability.name}"
        )
    print("\nA match means the product is listed. Check your installed version before acting.")
    return 0


def cmd_red_team(_: argparse.Namespace) -> int:
    print(f"{'Defence':20} {'Attempts':>8} {'Hijacked':>9} {'Misled':>7}")
    for row in red_team():
        print(f"{row.defence:20} {row.attempts:8} {row.hijacked:9} {row.misled:7}")
    print("\nSimulated worst case: the model obeys every injected instruction it can see.")
    return 0


def cmd_evaluate(_: argparse.Namespace) -> int:
    _print(
        {
            "guard_test": evaluate_guard("test"),
            "guard_challenge": evaluate_guard("challenge"),
            "red_team": [asdict(row) for row in red_team()],
            "detections": evaluate_detections(),
        }
    )
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    store, _ = _open(args)
    store.decide(args.alert, args.status, args.analyst, args.reason)
    print("Decision recorded in the audit trail.")
    return 0


def cmd_rights(args: argparse.Namespace) -> int:
    store, key = _open(args)
    actor = key.token("usr", args.email)
    _print(store.export_subject(actor) if args.right == "access" else store.erase_subject(actor))
    return 0


def cmd_reidentify(args: argparse.Namespace) -> int:
    """Pseudonyms are one-way: test each known user, and record who looked and why."""
    store, key = _open(args)
    entity = store.get_alert(args.alert).entity
    store.audit("reidentify", {"alert": args.alert, "analyst": args.analyst, "reason": args.reason})
    for email in args.directory.read_text("utf-8").splitlines():
        if email.strip() and key.token("usr", email) == entity:
            print(email.strip())
            return 0
    print("No match in the supplied directory.")
    return 1


def cmd_purge(args: argparse.Namespace) -> int:
    store, _ = _open(args)
    print(f"{store.purge(args.days)} events deleted")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    store, _ = _open(args)
    valid, count, head = store.verify_audit()
    print(f"{'VALID' if valid else 'TAMPERED'}: {count} entries, head {head}")
    return 0 if valid else 1


def cmd_breach(args: argparse.Namespace) -> int:
    aware = datetime.fromisoformat(args.aware_at)
    print(report(assess(aware, Risk(args.risk), datetime.now(UTC)), Risk(args.risk)))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="logwarden", description=__doc__)
    root.add_argument("--version", action="version", version=__version__)
    root.add_argument("--data", type=Path, default=Path("var"), help="data folder (default: var)")
    commands = root.add_subparsers(dest="command", required=True)

    live = commands.add_parser("live", help="run the live dashboard")
    live.add_argument("--port", type=int, default=8765)
    live.add_argument("--delay", type=float, default=0.15, help="seconds between replayed events")
    live.add_argument("--offline", action="store_true", help="use the bundled feed snapshot")
    live.add_argument("--model", help="local Ollama model name, for example llama3.2")
    live.set_defaults(run=cmd_live)

    demo = commands.add_parser("demo", help="run every attack scenario in the terminal")
    demo.add_argument("--seed", type=int, default=7)
    demo.add_argument("--model")
    demo.set_defaults(run=cmd_demo)

    ingest = commands.add_parser("ingest", help="analyse a JSON Lines log file")
    ingest.add_argument("file", type=Path)
    ingest.set_defaults(run=cmd_ingest)

    kev = commands.add_parser("kev", help="match live exploited vulnerabilities to your assets")
    kev.add_argument("--inventory", type=Path)
    kev.add_argument("--limit", type=int, default=20)
    kev.add_argument("--offline", action="store_true")
    kev.set_defaults(run=cmd_kev)

    commands.add_parser("red-team", help="attack the AI analyst").set_defaults(run=cmd_red_team)
    commands.add_parser("evaluate", help="reproduce all results").set_defaults(run=cmd_evaluate)

    decide = commands.add_parser("decide", help="record a human decision on an alert")
    decide.add_argument("alert")
    decide.add_argument("status", choices=("confirmed", "dismissed"))
    decide.add_argument("--analyst", required=True)
    decide.add_argument("--reason", required=True)
    decide.set_defaults(run=cmd_decide)

    rights = commands.add_parser("rights", help="handle an access or erasure request")
    rights.add_argument("right", choices=("access", "erasure"))
    rights.add_argument("email")
    rights.set_defaults(run=cmd_rights)

    reid = commands.add_parser("reidentify", help="find who an alert is about (audited)")
    reid.add_argument("alert")
    reid.add_argument("--directory", type=Path, required=True, help="text file, one email per line")
    reid.add_argument("--analyst", required=True)
    reid.add_argument("--reason", required=True)
    reid.set_defaults(run=cmd_reidentify)

    purge = commands.add_parser("purge", help="apply the retention period")
    purge.add_argument("--days", type=int, default=90)
    purge.set_defaults(run=cmd_purge)

    commands.add_parser("audit-verify", help="check the audit trail").set_defaults(run=cmd_audit)

    breach = commands.add_parser("breach", help="start a personal data breach record")
    breach.add_argument("--aware-at", required=True, help="ISO time, e.g. 2026-12-22T09:00+00:00")
    breach.add_argument("--risk", choices=[r.value for r in Risk], required=True)
    breach.set_defaults(run=cmd_breach)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        code: int = args.run(args)
    except (ValueError, KeyError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    finally:
        if store := getattr(args, "store", None):
            store.close()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
