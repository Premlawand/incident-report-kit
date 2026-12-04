"""Command line interface: incident-report-kit {init,validate,render}."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import IncidentError, build, validate
from .knowledge import PLAYBOOKS
from .render import html_page, markdown

TEMPLATE = {
    "id": "IR-2026-001", "title": "Short description of what happened", "type": "phishing",
    "status": "open", "impact": "medium", "urgency": "high", "handler": "Your Name", "reporter": "",
    "summary": "Two or three sentences for management: what happened, impact, current state.",
    "assets": ["HOSTNAME (owner / role)"],
    "timeline": [
        {"time": "2026-01-01T09:00:00Z", "event": "First malicious activity", "source": "EDR", "milestone": "start"},
        {"time": "2026-01-01T09:30:00Z", "event": "Alert raised", "source": "SIEM", "milestone": "detected"},
        {"time": "2026-01-01T10:00:00Z", "event": "Host isolated", "source": "SOC", "milestone": "contained"},
    ],
    "iocs": [{"type": "domain", "value": "bad.example", "note": "C2"}],
    "mitre": [{"id": "T1566.002", "evidence": "link in email"}],
    "root_cause": "", "actions_done": [], "lessons_learned": [],
}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="incident-report-kit", description="Turn an incident JSON file into a clean IR report.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s_init = sub.add_parser("init", help="print a template incident JSON")
    s_init.add_argument("--type", default="phishing", choices=sorted(PLAYBOOKS) + ["other"])
    s_val = sub.add_parser("validate", help="check an incident file")
    s_val.add_argument("file")
    s_r = sub.add_parser("render", help="render a report")
    s_r.add_argument("file")
    s_r.add_argument("-f", "--format", choices=["md", "html"], default="md")
    s_r.add_argument("-o", "--output", help="write to a file instead of stdout")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    if args.cmd == "init":
        print(json.dumps({**TEMPLATE, "type": args.type}, indent=2))
        return 0
    with open(args.file, encoding="utf-8") as f:
        try:
            inc = json.load(f)
        except json.JSONDecodeError as e:
            print(f"error: {args.file} is not valid JSON: {e}", file=sys.stderr)
            return 1
    if args.cmd == "validate":
        errs = validate(inc)
        for e in errs:
            print(f"error: {e}", file=sys.stderr)
        if not errs:
            m = build(inc)
            print(f"ok: {m['id']} priority {m['priority']}, {len(m['timeline'])} timeline entries, "
                  f"{len(m['iocs'])} IOCs, {len(m['techniques'])} techniques")
        return 1 if errs else 0
    try:
        m = build(inc)
    except IncidentError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    out = html_page(m) if args.format == "html" else markdown(m)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        print(f"wrote {args.output}")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
