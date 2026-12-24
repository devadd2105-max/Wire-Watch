"""Command line: simulate traffic, evaluate the detectors, or scan a flow log.

    python -m wirewatch simulate --day 20 --out day20.csv
    python -m wirewatch evaluate --report reports/evaluation.md
    python -m wirewatch detect day20.csv
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys

from .attack_map import TECHNIQUES, describe
from .evaluate import TRAIN_DAYS, build, run, to_markdown
from .features import window_rows
from .model import AnomalyDetector, Classifier
from .rules import apply_rules
from .simulate import read_csv, simulate, write_csv

SGT = dt.timezone(dt.timedelta(hours=8))


def cmd_simulate(args) -> None:
    kinds = args.attacks.split(",") if args.attacks else None
    flows = simulate(seed=args.day, hours=args.hours, kinds=kinds)
    write_csv(flows, args.out)
    attacks = sum(f.label == "attack" for f in flows)
    print(f"Wrote {len(flows)} flows ({attacks} from attacks) to {args.out}")


def cmd_evaluate(args) -> None:
    md = to_markdown(run())
    if args.report:
        with open(args.report, "w") as fh:
            fh.write(md)
        print(f"Wrote {args.report}")
    print(md)


def cmd_detect(args) -> None:
    rows = window_rows(read_csv(args.flows))
    if not rows:
        sys.exit(f"wirewatch: no readable flows in {args.flows}")
    train = build(TRAIN_DAYS)
    clf = Classifier().fit(train)
    anomaly = AnomalyDetector().fit([r for r in train if not r["label"]])

    techs = clf.predict_technique(rows)
    weird = anomaly.predict(rows)
    alerts = 0
    for r, tech, odd in zip(rows, techs, weird):
        fired = apply_rules(r)
        votes = (["rules"] if fired else []) + (["classifier"] if tech else []) + (["anomaly"] if odd else [])
        if len(votes) < args.min_votes:
            continue
        alerts += 1
        name = tech or (fired[0] if fired else "")
        when = dt.datetime.fromtimestamp(r["window_start"], SGT).strftime("%d %b %H:%M")
        print(f"[{when}] {r['src_ip']}: {describe(name)}  (flagged by {', '.join(votes)})")
        if name in TECHNIQUES:
            print(f"    why: {TECHNIQUES[name]['why']}")
            print(f"    next: {TECHNIQUES[name]['next_step']}")
    print(f"\n{alerts} alerts from {len(rows)} host windows "
          f"(needing at least {args.min_votes} detector(s) to agree).")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="wirewatch", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("simulate", help="write a simulated day of flows to CSV")
    s.add_argument("--day", type=int, default=20, help="which simulated day (also the random seed)")
    s.add_argument("--hours", type=float, default=8.0)
    s.add_argument("--attacks", help="comma-separated technique IDs to include, e.g. T1046,T1048")
    s.add_argument("--out", default="flows.csv")
    s.set_defaults(func=cmd_simulate)

    e = sub.add_parser("evaluate", help="compare rules, anomaly detector and classifier")
    e.add_argument("--report", help="also save the results as Markdown")
    e.set_defaults(func=cmd_evaluate)

    d = sub.add_parser("detect", help="scan a flow CSV and print alerts")
    d.add_argument("flows")
    d.add_argument("--min-votes", type=int, default=2, choices=[1, 2, 3],
                   help="how many detectors must agree before an alert is shown")
    d.set_defaults(func=cmd_detect)

    args = p.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
