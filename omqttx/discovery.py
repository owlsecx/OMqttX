from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Dict, List, Optional
import os
import re

from .config import CONFIG
from .path_helpers import read_text

# ═══════════════════════════════════════════════════════════════
# DISCOVERY  (--root / --scan)
# ═══════════════════════════════════════════════════════════════


_SKIP_DIRS = {"proc", "sys", "dev", "run", "tmp", "node_modules", ".git", "__pycache__", "snap", "lost+found"}

def sniff_kind(p: Path) -> Optional[str]:
    name = p.name.lower()
    parts = [x.lower() for x in p.parts]
    if name == "mosquitto.conf":
        return "mosquitto"
    if name == "emqx.conf":
        return "emqx"
    if name == "vernemq.conf":
        return "vernemq"
    if name in ("nats-server.conf", "nats.conf", "jetstream.conf"):
        return "nats"
    if name == "config.xml" and any("hivemq" in x for x in parts):
        return "hivemq"
    if name.endswith(".conf") and any(x.startswith("nats") for x in parts[-3:-1]):
        try:
            head = read_text(p, 256 * 1024)
        except OSError:
            return None
        if re.search(r"^\s*(port|listen|jetstream|cluster|accounts|authorization)\b", head, re.M):
            return "nats"
    return None

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in ("mosquitto", "emqx", "hivemq", "vernemq", "nats")}
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 10))
    base_depth = len(root.parts)
    n = 0
    for dp, dn, fn in os.walk(root, followlinks=False):
        dpp = Path(dp)
        depth = len(dpp.parts) - base_depth
        dn[:] = [x for x in dn if not (depth == 0 and x in _SKIP_DIRS) and x not in ("node_modules", ".git", "__pycache__")
                 and depth < max_depth]
        for f in fn:
            p = dpp / f
            k = sniff_kind(p)
            if k and path_is_file(p):
                if k == "mosquitto" and any(x == "conf.d" for x in p.parts):
                    continue
                found[k].append(p)
                n += 1
                if n >= limit:
                    return found
    return found
