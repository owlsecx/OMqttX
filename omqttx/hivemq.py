from __future__ import annotations

from .presence import path_entries, path_exists, path_is_dir
from pathlib import Path
from typing import Any, Dict, List, Optional
import re
import xml.etree.ElementTree as ET

from .path_helpers import Ctx, check_config_perms, check_key_file, is_loopback, read_text, weak_tls_versions
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# HIVEMQ CE — config.xml  (entities refused)
# ═══════════════════════════════════════════════════════════════


_XML_DANGER = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.I)

def safe_xml(text: str) -> ET.Element:
    if _XML_DANGER.search(text):
        raise ValueError("DTD / ENTITY declarations are refused")
    root = ET.fromstring(text)
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root

def _xt(el: Optional[ET.Element], path: str, default: str = "") -> str:
    if el is None:
        return default
    x = el.find(path)
    return (x.text or "").strip() if x is not None and x.text is not None else default

def _hivemq_extensions(path: Path) -> Optional[Path]:
    for cand in (path.parent.parent / "extensions", path.parent / "extensions"):
        if path_is_dir(cand):
            return cand
    return None

def audit_hivemq(ctx: Ctx, path: Path) -> Dict[str, Any]:
    disp = ctx.display(path)
    text = read_text(path)
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {"role": "HiveMQ CE broker"}
    m = _XML_DANGER.search(text)
    if m:
        ln = text[:m.start()].count("\n") + 1
        ff.append(finding("OMX-063", m.group(0) + " … — parsing refused", disp, ln))
        return {"findings": ff, "summary": summary}
    try:
        root = safe_xml(text)
    except (ET.ParseError, ValueError) as e:
        ff.append(finding("OMX-114", "XML: " + str(e), disp))
        return {"findings": ff, "summary": summary}

    def line_of(tag: str, idx: int = 0) -> int:
        pos = -1
        for _ in range(idx + 1):
            pos = text.find("<" + tag, pos + 1)
            if pos < 0:
                return 0
        return text[:pos].count("\n") + 1

    lst = root.find("listeners")
    counts: Dict[str, int] = {}
    tls_count = 0
    if lst is None or len(list(lst)) == 0:
        ff.append(finding("OMX-061", "no <listeners> — default tcp-listener 0.0.0.0:1883", disp))
    else:
        for el in lst:
            tag = el.tag if isinstance(el.tag, str) else ""
            idx = counts.get(tag, 0)
            counts[tag] = idx + 1
            ln = line_of(tag, idx)
            bind = _xt(el, "bind-address", "0.0.0.0")
            port = _xt(el, "port", "?")
            where = tag + " " + bind + ":" + port
            if tag in ("tcp-listener", "websocket-listener"):
                if not is_loopback(bind):
                    ff.append(finding("OMX-061", where, disp, ln))
            elif tag in ("tls-tcp-listener", "tls-websocket-listener"):
                tls_count += 1
                tls = el.find("tls")
                mode = _xt(tls, "client-authentication-mode", "NONE").upper()
                if mode == "NONE":
                    ff.append(finding("OMX-062", where + " client-authentication-mode " + mode, disp, ln))
                protos = [(p.text or "").strip() for p in tls.findall("protocols/protocol")] if tls is not None else []
                wv = weak_tls_versions(protos)
                if wv:
                    ff.append(finding("OMX-021", where + " protocols " + ", ".join(protos), disp, ln))
                ks = _xt(tls, "keystore/path")
                if ks:
                    ff.extend(check_key_file(ctx, ks, path.parent, disp, ln, "keystore"))
    summary["listeners"] = ", ".join(k + "×" + str(v) for k, v in counts.items()) or "default"
    ext = _hivemq_extensions(path)
    if ext is None:
        ff.append(finding("OMX-066", "no extensions/ directory beside " + disp, disp))
    else:
        exts = sorted(p for p in path_entries(ext) if path_is_dir(p))
        active = [p.name for p in exts if not path_exists(p / "DISABLED")]
        summary["extensions"] = ", ".join(active) or "none"
        if "hivemq-allow-all-extension" in active:
            ff.append(finding("OMX-060", ctx.display(ext / "hivemq-allow-all-extension") + " has no DISABLED marker", disp))
        elif active:
            ff.append(finding("OMX-117", "active extensions: " + ", ".join(active), disp))
        else:
            ff.append(finding("OMX-033", "no active security extension — clients cannot authenticate", disp,
                              title="No authentication extension active"))
    ff.extend(check_config_perms(path, disp, False))
    return {"findings": ff, "summary": summary}
