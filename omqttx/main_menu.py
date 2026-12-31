from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import _module_audit_product, module_about, module_audit_root, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings, module_simulator
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Mosquitto Audit",     "mosquitto.conf + passwd + ACL"),
    ("2",  C.GREEN,   "ACL Analyzer",        "wildcards, patterns, $SYS, overlaps"),
    ("3",  C.GREEN,   "ACL Simulator",       "can user U write / read topic T?"),
    ("4",  C.CYAN,    "EMQX Audit",          "emqx.conf (HOCON v5 / flat v4)"),
    ("5",  C.CYAN,    "HiveMQ CE Audit",     "config.xml + extensions"),
    ("6",  C.CYAN,    "VerneMQ Audit",       "vernemq.conf"),
    ("7",  C.CYAN,    "NATS Audit",          "nats-server.conf"),
    ("8",  C.MAGENTA, "Offline Root",        "auto-discover in a mounted tree"),
    ("9",  C.MAGENTA, "Scan This Host",      "/etc /opt /usr/local/etc /var/lib"),
    ("10", C.BLUE,    "Rule Catalogue",      "all rules with CWE / ATT&CK"),
    ("11", C.BLUE,    "Explain Rule",        "why it matters & how to fix"),
    ("12", C.BLUE,    "Hardened Templates",  "secure baseline configs"),
    ("13", C.BLUE,    "Demo / Self-test",    "weak vs hardened sets"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, perms, secrets ..."),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  lambda: _module_audit_product("mosquitto"),
    "2":  lambda: _module_audit_product("acl"),
    "3":  module_simulator,
    "4":  lambda: _module_audit_product("emqx"),
    "5":  lambda: _module_audit_product("hivemq"),
    "6":  lambda: _module_audit_product("vernemq"),
    "7":  lambda: _module_audit_product("nats"),
    "8":  module_audit_root,
    "9":  module_scan_local,
    "10": module_rules,
    "11": module_explain,
    "12": module_hardening_template,
    "13": module_demo,
    "C": module_compare, "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
