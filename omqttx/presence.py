from __future__ import annotations

from pathlib import Path
from typing import List

# ═══════════════════════════════════════════════════════════════
# PATHS THIS USER MAY NOT LOOK AT
# ═══════════════════════════════════════════════════════════════

# pathlib raises PermissionError for them, which would end the audit half way.
DENIED: List[str] = []


def _denied(p: Path) -> None:
    if str(p) not in DENIED:
        DENIED.append(str(p))


def path_exists(p: Path) -> bool:
    """A path that cannot be looked at counts as present and is remembered."""
    try:
        return p.exists()
    except PermissionError:
        _denied(p)
        return True


def path_is_file(p: Path) -> bool:
    try:
        return p.is_file()
    except PermissionError:
        _denied(p)
        return False


def path_is_dir(p: Path) -> bool:
    try:
        return p.is_dir()
    except PermissionError:
        _denied(p)
        return False


def path_entries(p: Path) -> List[Path]:
    try:
        return list(p.iterdir())
    except PermissionError:
        _denied(p)
        return []


def denied_notes() -> List[str]:
    """One line for the report, if something could not be looked at."""
    if not DENIED:
        return []
    more = f" and {len(DENIED) - 5} more" if len(DENIED) > 5 else ""
    return ["not checked, permission denied: " + ", ".join(DENIED[:5]) + more]
