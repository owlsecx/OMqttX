from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Tuple
import re

from .config import CONFIG
from .path_helpers import Ctx, is_group_readable, is_world_readable, mode_str, read_text
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# PASSWORD FILE (mosquitto_passwd / vmq-passwd format)
# ═══════════════════════════════════════════════════════════════


def classify_hash(h: str) -> str:
    if re.fullmatch(r"\$7\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+", h):
        return "pbkdf2"
    if re.fullmatch(r"\$6\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+", h):
        return "sha512"
    if re.fullmatch(r"\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}", h):
        return "bcrypt"
    return "plaintext"

def audit_password_file(ctx: Ctx, path: str, base: Path, cfg_disp: str, line: int) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    rp = ctx.real(path, base)
    stats: Dict[str, Any] = {"users": 0, "pbkdf2": 0, "sha512": 0, "plaintext": 0}
    if not path_is_file(rp):
        ff.append(finding("OMX-004", "password_file " + path + " not found", cfg_disp, line))
        return ff, stats
    disp = ctx.display(rp)
    if CONFIG.get("check_perms", True) and (is_world_readable(rp) or is_group_readable(rp)):
        ff.append(finding("OMX-005", "mode " + mode_str(rp), disp,
                          severity="high" if is_world_readable(rp) else "medium"))
    try:
        text = read_text(rp)
    except OSError as e:
        ff.append(finding("OMX-115", str(e), disp))
        return ff, stats
    plain: List[Tuple[str, int]] = []
    legacy: List[Tuple[str, int]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        user, sep, h = ln.partition(":")
        if not sep:
            continue
        stats["users"] += 1
        kind = classify_hash(h)
        stats[kind] = stats.get(kind, 0) + 1
        if kind == "plaintext":
            plain.append((user, n))
        elif kind == "sha512":
            legacy.append((user, n))
    for user, n in plain:
        ff.append(finding("OMX-006", "user '" + user + "' password stored in clear text", disp, n))
    if legacy:
        ff.append(finding("OMX-007", str(len(legacy)) + " entr" + ("y" if len(legacy) == 1 else "ies") +
                          " (" + ", ".join(u for u, _ in legacy[:5]) + ")", disp, legacy[0][1]))
    return ff, stats
