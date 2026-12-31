from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .config import CONFIG
from .hocon_parser import _is_var, hget, lno, parse_hocon
from .path_helpers import Ctx, check_config_perms, check_key_file, is_all_interfaces, parse_size, read_text, split_hostport, weak_tls_versions
from .rule_catalogue import finding, mask, truthy

# ═══════════════════════════════════════════════════════════════
# EMQX — emqx.conf (5.x HOCON)
# ═══════════════════════════════════════════════════════════════


_EMQX_DEFAULT_COOKIE = "emqxsecretcookie"

def _emqx_resolve(ctx: Ctx, raw: str, base: Path) -> Path:
    s = str(raw)
    s = s.replace("${EMQX_ETC_DIR}", str(base)).replace("${EMQX_DATA_DIR}", str(base / "data"))
    if s.startswith("etc/"):
        return base / s[4:]
    return Path(s) if Path(s).is_absolute() and str(base) in s else ctx.real(s, base)

def _emqx_acl_check(ctx: Ctx, path: Path, disp: str, line: int, rules_text: Optional[str] = None) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if rules_text is None:
        if not path_is_file(path):
            ff.append(finding("OMX-009", "authorization file source " + str(path) + " not found", disp, line))
            return ff
        try:
            rules_text = read_text(path)
        except OSError as e:
            return [finding("OMX-115", str(e), ctx.display(path))]
        src = ctx.display(path)
    else:
        src = disp
    for n, ln in enumerate(rules_text.splitlines(), 1 if rules_text is not None else line):
        s = ln.split("%", 1)[0]
        if re.search(r"\{\s*allow\s*,\s*all\s*\}\s*\.", s):
            ff.append(finding("OMX-045", s.strip(), src, n))
        m = re.search(r"\{\s*allow\s*,\s*(all|\{[^}]*\})\s*,\s*(publish|all)\s*,\s*\[\s*\"#\"\s*\]\s*\}", s)
        if m:
            ff.append(finding("OMX-010", s.strip(), src, n, severity="critical" if m.group(1) == "all" else "high"))
    return ff

def _emqx_listeners_v5(d: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    out: List[Tuple[str, str, Dict[str, Any]]] = []
    ls = d.get("listeners")
    if not isinstance(ls, dict):
        return [("tcp", "default", {"bind": "0.0.0.0:1883", "_implicit": True}),
                ("ssl", "default", {"bind": "0.0.0.0:8883", "_implicit": True}),
                ("ws", "default", {"bind": "0.0.0.0:8083", "_implicit": True}),
                ("wss", "default", {"bind": "0.0.0.0:8084", "_implicit": True})]
    for typ, named in ls.items():
        if not isinstance(named, dict):
            continue
        for name, cfg in named.items():
            if isinstance(cfg, dict):
                out.append((typ, name, cfg))
    return out

def audit_emqx(ctx: Ctx, path: Path) -> Dict[str, Any]:
    disp = ctx.display(path)
    base = path.parent
    text = read_text(path)
    d, lines, errors, includes = parse_hocon(text)
    ff: List[Dict[str, Any]] = []
    for n, e in errors[:10]:
        ff.append(finding("OMX-114", e, disp, n))
    has_secret = False
    summary: Dict[str, Any] = {"role": "EMQX 5.x broker"}
    authn = d.get("authentication")
    active = []
    if isinstance(authn, dict):
        authn = [authn]
    if isinstance(authn, list):
        active = [a for a in authn if isinstance(a, dict) and truthy(a.get("enable", True)) is not False]
    if not active:
        ev = "authentication = " + ("[] / disabled" if authn is not None else "not configured (anonymous by default)")
        ff.append(finding("OMX-040", ev, disp, lno(lines, "authentication")))
    for a in active:
        alg = hget(a, "password_hash_algorithm.name")
        if str(alg).lower() == "plain":
            ff.append(finding("OMX-047", str(a.get("mechanism", "?")) + "/" + str(a.get("backend", "?")) +
                              " password_hash_algorithm.name = plain", disp, lno(lines, "authentication")))
        for sk in ("password", "secret"):
            if isinstance(a.get(sk), str) and a.get(sk) and not _is_var(a.get(sk)):
                has_secret = True
    authz = d.get("authorization") if isinstance(d.get("authorization"), dict) else {}
    nm = str(authz.get("no_match", "allow")).lower()
    if nm == "allow":
        ff.append(finding("OMX-041", "authorization.no_match = allow" + ("" if "no_match" in authz else " (default)"),
                          disp, lno(lines, "authorization.no_match", "authorization")))
    if str(authz.get("deny_action", "ignore")).lower() == "ignore":
        ff.append(finding("OMX-049", "authorization.deny_action = " + str(authz.get("deny_action", "ignore (default)")),
                          disp, lno(lines, "authorization.deny_action", "authorization")))
    srcs = authz.get("sources")
    if srcs is None and not authz:
        srcs = [{"type": "file", "path": "${EMQX_ETC_DIR}/acl.conf", "_implicit": True}]
    for s in srcs or []:
        if isinstance(s, dict) and str(s.get("type", "")).lower() == "file" and truthy(s.get("enable", True)) is not False:
            if "rules" in s and isinstance(s["rules"], str):
                ff.extend(_emqx_acl_check(ctx, base, disp, lno(lines, "authorization.sources"), s["rules"]))
            else:
                p = _emqx_resolve(ctx, str(s.get("path", "${EMQX_ETC_DIR}/acl.conf")), base)
                if path_is_file(p) or not s.get("_implicit"):
                    ff.extend(_emqx_acl_check(ctx, p, disp, lno(lines, "authorization.sources")))
    dp = hget(d, "dashboard.default_password")
    du = hget(d, "dashboard.default_username", "admin")
    if dp is None or str(dp) == "public":
        ff.append(finding("OMX-042", "dashboard.default_username = " + str(du) + ", default_password = " +
                          ("public" if dp is not None else "unset (→ public)"), disp,
                          lno(lines, "dashboard.default_password", "dashboard"),
                          severity="critical" if dp is not None else "high"))
    elif not _is_var(dp):
        has_secret = True
    dh = hget(d, "dashboard.listeners.http")
    dhs = hget(d, "dashboard.listeners.https")
    http_on = dh is None or truthy(dh.get("enable", True)) is not False if isinstance(dh, dict) else dh is None
    https_on = isinstance(dhs, dict) and truthy(dhs.get("enable", True)) is not False
    bind = str(dh.get("bind", 18083)) if isinstance(dh, dict) else "18083"
    if http_on and not https_on and is_all_interfaces(split_hostport(bind)[0]):
        ff.append(finding("OMX-046", "dashboard.listeners.http.bind = " + bind + ("" if dh else " (default)"),
                          disp, lno(lines, "dashboard.listeners.http", "dashboard")))
    # listeners
    lst = _emqx_listeners_v5(d)
    tls_on = False
    plain_exposed: List[str] = []
    for typ, name, cfg in lst:
        if truthy(cfg.get("enable", True)) is False:
            continue
        bind = str(cfg.get("bind", {"tcp": 1883, "ssl": 8883, "ws": 8083, "wss": 8084, "quic": 14567}.get(typ, 0)))
        ex = is_all_interfaces(split_hostport(bind)[0])
        lid = "listeners." + typ + "." + name
        if truthy(cfg.get("enable_authn", True)) is False:
            ff.append(finding("OMX-040", lid + ".enable_authn = false", disp, lno(lines, lid), severity="high"))
        if typ in ("ssl", "wss", "quic"):
            tls_on = True
            so = cfg.get("ssl_options", {}) if isinstance(cfg.get("ssl_options"), dict) else {}
            if str(so.get("verify", "verify_none")) == "verify_none" or truthy(so.get("fail_if_no_peer_cert", False)) is False:
                ff.append(finding("OMX-050", lid + ".ssl_options.verify = " + str(so.get("verify", "verify_none")) +
                                  ", fail_if_no_peer_cert = " + str(so.get("fail_if_no_peer_cert", False)), disp,
                                  lno(lines, lid + ".ssl_options", lid), severity="low"))
            if "versions" in so and weak_tls_versions(so["versions"]):
                ff.append(finding("OMX-021", lid + ".ssl_options.versions = " + str(so["versions"]), disp,
                                  lno(lines, lid + ".ssl_options.versions", lid)))
            kf = so.get("keyfile")
            if isinstance(kf, str) and kf and "${" not in kf:
                ff.extend(check_key_file(ctx, kf, base, disp, lno(lines, lid + ".ssl_options.keyfile", lid), "keyfile"))
        elif typ == "tcp" and ex:
            plain_exposed.append(lid + " bind " + bind)
        elif typ == "ws" and ex:
            ff.append(finding("OMX-048", lid + ".bind = " + bind + (" (default)" if cfg.get("_implicit") else ""),
                              disp, lno(lines, lid)))
    if not tls_on:
        ff.append(finding("OMX-044", "no ssl / wss listener enabled" +
                          ("; " + plain_exposed[0] if plain_exposed else ""), disp, lno(lines, "listeners")))
    elif plain_exposed:
        ff.append(finding("OMX-044", plain_exposed[0] + " plaintext next to TLS listener", disp,
                          lno(lines, "listeners.tcp"), severity="medium",
                          title="Plain TCP MQTT listener exposed alongside TLS"))
    for lp in ("log.console.level", "log.file.default.level", "log.console_handler.level", "log.file_handlers.default.level"):
        if str(hget(d, lp, "")).lower() in ("debug", "all"):
            ff.append(finding("OMX-051", lp + " = debug", disp, lno(lines, lp)))
    mps = hget(d, "mqtt.max_packet_size")
    if mps is not None:
        sz = parse_size(mps)
        if sz is not None and sz > int(CONFIG.get("max_packet_mb", 16)) * 1024 * 1024:
            ff.append(finding("OMX-028", "mqtt.max_packet_size = " + str(mps), disp, lno(lines, "mqtt.max_packet_size")))
    ck = hget(d, "node.cookie")
    if ck is None or str(ck) == _EMQX_DEFAULT_COOKIE:
        ff.append(finding("OMX-043", "node.cookie = " + (_EMQX_DEFAULT_COOKIE if ck is not None else "unset (→ " +
                                                          _EMQX_DEFAULT_COOKIE + ")"), disp, lno(lines, "node.cookie")))
    elif not _is_var(ck):
        has_secret = True
        if len(str(ck)) < 16:
            ff.append(finding("OMX-043", "node.cookie is short: " + mask(ck), disp, lno(lines, "node.cookie"),
                              severity="medium", title="Weak Erlang distribution cookie"))
    ff.extend(check_config_perms(path, disp, has_secret))
    summary["includes"] = len(includes)
    summary["top_keys"] = len(d)
    return {"findings": ff, "summary": summary}
