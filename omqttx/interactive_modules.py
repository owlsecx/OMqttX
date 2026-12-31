from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __version__, __website__
from .acl_simulator import acl_from_mosquitto, render_simulation, simulate_file
from .audit_scoring import audit_targets, filter_min
from .batch_module import _safe_name, offer_export
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import discover
from .finding_model import PRODUCTS, SEVERITIES, _SEV_COLOR, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .path_helpers import Ctx
from .rendering import render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import offer_clipboard, offer_save
from .ui_primitives import ask, err, hint, info, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not path_is_file(p):
        err("Not found: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _module_audit_product(kind: str) -> None:
    print_header("Audit " + PRODUCTS[kind])
    hint("Referenced files (include_dir, password / ACL files, acl.conf, extensions/) are followed automatically.")
    p = _ask_path("Path to file")
    if p:
        _run_and_show({kind: [p]}, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering broker configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    if not any(found.values()):
        warn("No Mosquitto / EMQX / HiveMQ / VerneMQ / NATS configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(10) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Auto-discover & audit an offline tree (--root)")
    hint("Mount a disk image / container export and point OMqttX at its root; paths are resolved inside it.")
    p = _ask_path("Root directory", must_dir=True)
    if p:
        _discover_and_run(p, Ctx(str(p)), _safe_name(str(p)))

def _scan_bases() -> List[Path]:
    return [Path(x) for x in ("/etc", "/opt", "/usr/local/etc", "/var/lib") if path_is_dir(Path(x))]

def module_scan_local() -> None:
    print_header("Scan this host")
    found: Dict[str, List[Path]] = {}
    for r in _scan_bases():
        for k, v in discover(r).items():
            found.setdefault(k, []).extend(v)
    _run_and_show(found, Ctx(None), "localhost")

def module_simulator() -> None:
    print_header("ACL simulator — can user U read / write topic T?")
    hint("Mosquitto 2.x semantics: deny first, then topic / pattern grants; no match = denied. Accepts acl_file or mosquitto.conf.")
    p = _ask_path("ACL file or mosquitto.conf")
    if not p:
        return
    acl = p
    if p.name.endswith(".conf"):
        acl2 = acl_from_mosquitto(Ctx(None), p)
        if not acl2:
            err("No readable acl_file referenced by " + str(p))
            return
        acl = acl2
        info("Using " + str(acl))
    while True:
        user = ask("User (anonymous / '-' for none, empty to stop)")
        if not user:
            return
        act = ask("Action (read/subscribe | write/publish)", "write")
        topic = ask("Topic or subscription filter")
        if not topic:
            continue
        cid = ask("Client id", user if user not in ("-", "anonymous") else "")
        try:
            res = simulate_file(acl, user, act, topic, cid or None)
        except ValueError as e:
            err(str(e))
            continue
        render_simulation(res)
        print()

def module_rules() -> None:
    print_header("Rule catalogue (" + str(len(RULES)) + " rules)")
    rows = []
    for rid in sorted(RULES):
        r = RULES[rid]
        rows.append([rid, color(r["severity"], _SEV_COLOR.get(r["severity"], C.WHITE)), r["product"], r["title"],
                     r["cwe"] or "-"])
    table(["ID", "Severity", "Product", "Title", "CWE"], rows, max_col=60)

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule id (e.g. OMX-010 or 10)")
    txt = explain_rule(rid) if rid else None
    print("\n" + txt) if txt else err("Unknown rule.")

def module_demo() -> None:
    print_header("Self-test / demo")
    code = run_demo(verbose=True)
    (ok if code == 0 else err)("demo exit code " + str(code))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    hint("Available: " + ", ".join(HARDENED_TEMPLATES) + ", all")
    which = ask("Template", "all").lower()
    if which != "all" and which not in HARDENED_TEMPLATES:
        err("Unknown template."); return
    txt = template_text(which)
    print("\n" + color(txt, C.WHITE))
    offer_save(txt, HARDENED_TEMPLATES[which][0] if which in HARDENED_TEMPLATES else "omqttx-hardened.txt")
    offer_clipboard(txt)

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OMqttX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "omqttx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings  (" + str(_CONFIG_FILE) + ")")
        items = list(_DEFAULT_CONFIG)
        for i, k in enumerate(items, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k:<18} {color(str(CONFIG[k]), C.CYAN)}")
        ch = ask("Option number (empty = back)")
        if not ch.isdigit() or not 1 <= int(ch) <= len(items):
            return
        k = items[int(ch) - 1]
        if isinstance(CONFIG[k], bool):
            CONFIG[k] = not CONFIG[k]
        else:
            nv = ask("New value for " + k, str(CONFIG[k]))
            if (k == "min_severity" and nv not in SEVERITIES) or (k == "fail_on" and nv not in ["none"] + SEVERITIES[:5]):
                err("invalid severity"); continue
            try:
                CONFIG[k] = int(nv) if isinstance(_DEFAULT_CONFIG[k], int) else nv
            except ValueError:
                err("integer expected"); continue
        if save_config(CONFIG):
            ok("Saved " + k + " = " + str(CONFIG[k]))

def module_about() -> None:
    print_header("About OMqttX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Coverage: " + ", ".join(PRODUCTS.values()))
    print()
    hint("OMqttX is strictly read-only and offline: it never connects to a broker.")
    hint("Secrets are masked in every output; XML DOCTYPE / ENTITY declarations are refused.")
    hint("Audit only systems you own or are authorized to assess.")
