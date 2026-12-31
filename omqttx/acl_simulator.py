from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, Optional

from .acl_analyser import normalize_action, parse_acl, simulate
from .colour_design_system import C, color
from .mosquitto_parser import parse_mosquitto
from .path_helpers import Ctx, read_text

# ═══════════════════════════════════════════════════════════════
# ACL SIMULATOR FRONT-END
# ═══════════════════════════════════════════════════════════════


def acl_from_mosquitto(ctx: Ctx, conf_path: Path) -> Optional[Path]:
    try:
        conf = parse_mosquitto(ctx, conf_path)
    except OSError:
        return None
    for v, _n, _f in conf.multi.get("acl_file", []):
        p = ctx.real(v, conf_path.parent)
        if path_is_file(p):
            return p
    return None

def simulate_file(acl_path: Path, user: str, action: str, topic: str, clientid: Optional[str] = None) -> Dict[str, Any]:
    entries, _errs = parse_acl(read_text(acl_path))
    res = simulate(entries, user, action, topic, clientid)
    res.update({"user": user if user not in ("", "-", "anon", "anonymous") else "anonymous", "action": normalize_action(action),
                "topic": topic, "clientid": clientid or (user if user not in ("-", "anonymous") else ""),
                "acl_file": str(acl_path)})
    return res

def render_simulation(res: Dict[str, Any]) -> None:
    verdict = color("ALLOWED", C.GREEN + C.BOLD) if res["allowed"] else color("DENIED", C.RED + C.BOLD)
    print()
    print("  " + color(res["user"], C.CYAN) + " " + color(res["action"], C.WHITE) + " " +
          color(res["topic"], C.ORANGE) + "  →  " + verdict)
    print("  " + color("reason: ", C.DIM) + res["reason"])
    if res.get("line"):
        print("  " + color("rule:   ", C.DIM) + "line " + str(res["line"]) + " of " + res["acl_file"])

def simulation_text(res: Dict[str, Any]) -> str:
    return (res["user"] + " " + res["action"] + " " + res["topic"] + " -> " +
            ("ALLOWED" if res["allowed"] else "DENIED") + " (" + res["reason"] + ")")
