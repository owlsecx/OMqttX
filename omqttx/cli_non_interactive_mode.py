from __future__ import annotations

from .accepted import apply_accepted, load_accepted
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .colour_design_system import _strip_ansi






from .recognise import known_only
from .presence import denied_notes
import contextlib
from .presence import path_exists, path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .acl_simulator import acl_from_mosquitto, render_simulation, simulate_file, simulation_text
from .audit_scoring import _AUDITORS, audit_targets, filter_min, worst_severity
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .discovery import discover
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .interactive_modules import _scan_bases
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OMqttX --mosquitto /etc/mosquitto/mosquitto.conf       audit Mosquitto (+ passwd, ACL, include_dir)
  OMqttX --acl /etc/mosquitto/acl                        ACL semantic analysis only
  OMqttX --acl acl --simulate sensor1 write devices/sensor2/cmd
  OMqttX --mosquitto mosquitto.conf --simulate - publish factory/line1/cmd   (anonymous)
  OMqttX --emqx /etc/emqx/emqx.conf --hivemq /opt/hivemq/conf/config.xml
  OMqttX --vernemq /etc/vernemq/vernemq.conf --nats /etc/nats/nats-server.conf
  OMqttX --root /mnt/image --sarif -o omqttx.sarif --min-severity medium --fail-on high
  OMqttX --scan                                          discover configs on this host
  OMqttX --list-rules --format md
  OMqttX --explain OMX-014
  OMqttX --template mosquitto > mosquitto-hardened.conf
  OMqttX --demo                                          self-test (exit 3 if a detection is missed)

  OMqttX … -o report.html --accept accepted.json      known exceptions stay out of the score
  OMqttX … --baseline old.json                        what is new, what was resolved
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
            (--simulate: 0 allowed · 4 denied)
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(10) +
                 r["category"].ljust(11) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not path_exists(Path(c).expanduser())) else Path(c).expanduser()
    return p if path_is_file(p) else None


def _show_diff(diff: Dict[str, Any], fmt: str, args: argparse.Namespace) -> int:
    """Print or save a comparison; --fail-on looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        render_diff(diff)
    floor = args.fail_on or CONFIG.get("fail_on", "none")
    if floor != "none" and any(sev_at_least(f["severity"], floor) for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OMqttX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OMqttX — offline IoT message-broker configuration & ACL auditor "
                    "(Mosquitto, EMQX, HiveMQ CE, VerneMQ, NATS)")
    for kind, meta in (("mosquitto", "mosquitto.conf"), ("acl", "Mosquitto / VerneMQ acl_file"),
                       ("emqx", "emqx.conf"), ("hivemq", "HiveMQ conf/config.xml"),
                       ("vernemq", "vernemq.conf"), ("nats", "nats-server.conf")):
        parser.add_argument("--" + kind, metavar="FILE", action="append", help=meta + " (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--simulate", nargs=3, metavar=("USER", "ACTION", "TOPIC"),
                        help="ACL simulator: USER ('-' = anonymous) read|subscribe|write|publish TOPIC")
    parser.add_argument("--client-id", help="client id for %%c patterns in --simulate (default: USER)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5], help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--html", action="store_true", help="shortcut for --format html")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--mosquitto-version", type=int, choices=[1, 2], help="assume Mosquitto 1.x or 2.x defaults")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OMX-010)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OMqttX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    if args.mosquitto_version:
        CONFIG["mosquitto_major"] = args.mosquitto_version
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = next((k for k in EXPORTERS if k != "txt" and getattr(args, k, False)), "") or args.format or (
        by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            return _show_diff(compare_reports(*map(load_report, args.compare)), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        if fmt != "txt":
            print("[ERROR] --demo writes plain text only", file=sys.stderr)
            return 1
        if not args.output:
            return run_demo(verbose=not args.quiet)
        with contextlib.redirect_stdout(io.StringIO()) as shown_text:
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(shown_text.getvalue()), args.output) or rc

    if args.root and not path_is_dir(Path(args.root).expanduser()):
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    targets: Dict[str, List[Path]] = {k: [] for k in _AUDITORS}
    for kind in _AUDITORS:
        for c in getattr(args, kind) or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            targets[kind].append(p)

    if args.simulate:
        user, action, topic = args.simulate
        acl = targets["acl"][0] if targets["acl"] else None
        if acl is None and targets["mosquitto"]:
            acl = acl_from_mosquitto(ctx, targets["mosquitto"][0])
        if acl is None:
            print("[ERROR] --simulate needs --acl FILE or --mosquitto FILE with a readable acl_file", file=sys.stderr)
            return 1
        try:
            res = simulate_file(acl, user, action, topic, args.client_id)
        except ValueError as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        if fmt == "json":
            _emit(json.dumps(res, indent=2), args.output)
        elif args.output:
            _emit(simulation_text(res), args.output)
        else:
            render_simulation(res)
        return 0 if res["allowed"] else 4

    named = {str(p) for p in [p for v in targets.values() for p in v]}
    if args.root or args.scan:
        bases = [ctx.root] if ctx.root else _scan_bases()
        known = {str(p.resolve()) for g in targets.values() for p in g}
        any_found = False
        for base in bases:
            for k, v in discover(base).items():
                for p in v:
                    any_found = True
                    if str(p.resolve()) not in known:
                        known.add(str(p.resolve()))
                        targets[k].append(p)
        if not any_found:
            print("[!] no broker configs discovered under " + ", ".join(str(b) for b in bases), file=sys.stderr)
    if not any(targets.values()):
        if args.root or args.scan:
            return 1
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[Path, str]] = []
    targets = known_only(targets, skipped)
    for p, why in skipped:
        print(("[ERROR] " if str(p) in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    if not (any(targets.values())):
        return 1
    result = audit_targets(targets, ctx)
    if not result["reports"]:
        print("[ERROR] nothing to audit", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)
    result["notes"] = (result.get("notes") or []) + denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = dict(filter_min(result, min_sev), min_severity=min_sev)
    if args.baseline:
        try:
            return _show_diff(compare_reports(load_report(args.baseline), shown), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rc = 1 if any(str(p) in named for p, _ in skipped) else 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output) or rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws not in ("pass", "info"):
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
