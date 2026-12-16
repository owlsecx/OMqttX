from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "auth":      "Authentication & Anonymous Access",
    "acl":       "Authorization / Topic ACLs",
    "tls":       "TLS / mTLS",
    "exposure":  "Network Exposure & Listeners",
    "dashboard": "Dashboards, Management & Monitoring",
    "bridge":    "Bridges, Clusters & Leaf Nodes",
    "secrets":   "Credentials & Secrets",
    "perms":     "File Permissions",
    "limits":    "Resource Limits (DoS)",
    "logging":   "Logging & Audit",
    "parser":    "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {
    "mosquitto": "Eclipse Mosquitto", "acl": "Mosquitto / VerneMQ ACL file",
    "emqx": "EMQX", "hivemq": "HiveMQ CE", "vernemq": "VerneMQ", "nats": "NATS Server",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
