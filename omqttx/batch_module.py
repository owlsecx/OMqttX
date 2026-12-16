from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict
import re

from .colour_design_system import C, color
from .exports import EXPORTERS
from .save_clipboard import offer_clipboard, offer_save
from .ui_primitives import warn

# ═══════════════════════════════════════════════════════════════
# MODULE — BATCH AUDIT
# ═══════════════════════════════════════════════════════════════


def offer_export(result: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not result or not result.get("reports"):
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    try:
        fmt = keys[int(ch) - 1]
    except (ValueError, IndexError):
        warn("Invalid choice — using TXT.")
        fmt = "txt"
    fn, ext = EXPORTERS[fmt]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "omqttx-" + (label or "audit") + "-" + ts
    data = fn(result)
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).name or "audit")[:60]
