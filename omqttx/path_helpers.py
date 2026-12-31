from __future__ import annotations

from .presence import path_exists
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re
import stat

from .config import CONFIG
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware) & PERMISSIONS
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the broker to a path on this machine."""
        p = (p or "").strip().strip('"\'')
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def _mode_has(p: Path, bit: int) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & bit)

def is_world_readable(p: Path) -> bool: return _mode_has(p, stat.S_IROTH)
def is_group_readable(p: Path) -> bool: return _mode_has(p, stat.S_IRGRP)
def is_world_writable(p: Path) -> bool: return _mode_has(p, stat.S_IWOTH)
def is_group_writable(p: Path) -> bool: return _mode_has(p, stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def read_text(p: Path, limit: int = 4 * 1024 * 1024) -> str:
    with open(p, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise OSError("file larger than " + str(limit // 1024 // 1024) + " MB — refused")
    return data.decode("utf-8", errors="replace")

def check_config_perms(p: Path, disp: str, has_secrets: bool) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not path_exists(p):
        return ff
    if is_world_writable(p) or is_group_writable(p):
        ff.append(finding("OMX-110", "mode " + mode_str(p), disp,
                          severity="high" if is_world_writable(p) else "medium"))
    if has_secrets and is_world_readable(p):
        ff.append(finding("OMX-111", "mode " + mode_str(p) + " and contains credentials", disp))
    return ff

def check_key_file(ctx: Ctx, path: str, base: Path, disp: str, line: int, kind: str = "keyfile") -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    rp = ctx.real(path, base)
    if not str(path).strip():
        return ff
    if not path_exists(rp):
        ff.append(finding("OMX-113", kind + " " + path + " not found", disp, line))
        return ff
    if kind in ("keyfile", "key_file", "keystore") and CONFIG.get("check_perms", True):
        if is_world_readable(rp) or is_group_readable(rp):
            ff.append(finding("OMX-112", path + " mode " + mode_str(rp), disp, line,
                              severity="high" if is_world_readable(rp) else "medium"))
    return ff

def _host_only(addr: str) -> str:
    a = (addr or "").strip().strip('"\'').lower()
    if a.startswith("[") and "]" in a:
        return a[1:a.index("]")]
    return a.split(":")[0] if a.count(":") == 1 else a

def is_all_interfaces(addr: str) -> bool:
    return _host_only(addr) in ("", "0.0.0.0", "::", "*", "any", "0")

def is_loopback(addr: str) -> bool:
    a = _host_only(addr)
    return a.startswith("127.") or a in ("localhost", "::1")

def split_hostport(v: str, default_port: int = 0) -> Tuple[str, int]:
    s = str(v).strip().strip('"\'')
    if re.fullmatch(r"\d+", s):
        return "", int(s)
    m = re.fullmatch(r"\[([^\]]*)\]:(\d+)", s)
    if m:
        return m.group(1), int(m.group(2))
    if s.count(":") == 1:
        h, _, p = s.partition(":")
        return h, int(p) if p.isdigit() else default_port
    return s, default_port

def parse_size(v: Any) -> Optional[int]:
    s = str(v).strip().strip('"\'').upper().replace(" ", "")
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(B|K|KB|KIB|M|MB|MIB|G|GB|GIB)?", s)
    if not m:
        return None
    n = float(m.group(1))
    mult = {"": 1, "B": 1, "K": 1024, "KB": 1024, "KIB": 1024, "M": 1024 ** 2, "MB": 1024 ** 2,
            "MIB": 1024 ** 2, "G": 1024 ** 3, "GB": 1024 ** 3, "GIB": 1024 ** 3}[m.group(2) or ""]
    return int(n * mult)

def weak_tls_versions(v: Any) -> List[str]:
    if isinstance(v, list):
        items = [str(x) for x in v]
    else:
        items = re.split(r"[\s,]+", str(v))
    out = []
    for it in items:
        t = it.strip().strip('"\'[]').lower().replace("_", ".").replace("-", "")
        if t in ("tlsv1", "tlsv1.0", "tls1", "tls1.0", "tlsv1.1", "tls1.1", "sslv3", "tls10", "tls11"):
            out.append(it.strip().strip('"\'[]'))
    return out
