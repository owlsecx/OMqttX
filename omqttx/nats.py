from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import re

from .hocon_parser import _is_var, hget, lno, parse_hocon, scalar
from .path_helpers import Ctx, check_config_perms, check_key_file, is_loopback, parse_size, read_text, split_hostport, weak_tls_versions
from .rule_catalogue import finding, mask, truthy

# ═══════════════════════════════════════════════════════════════
# NATS — nats-server.conf
# ═══════════════════════════════════════════════════════════════


def _nats_users(block: Any) -> List[Dict[str, Any]]:
    if not isinstance(block, dict):
        return []
    us = block.get("users")
    if isinstance(us, list):
        return [u for u in us if isinstance(u, dict)]
    return []

def _is_bcrypt(v: Any) -> bool:
    return isinstance(v, str) and v.startswith("$2")

def _perm_allows_all(p: Any) -> bool:
    if isinstance(p, str):
        return p.strip() == ">"
    if isinstance(p, list):
        return any(isinstance(x, str) and x.strip() == ">" for x in p)
    if isinstance(p, dict):
        return _perm_allows_all(p.get("allow")) and not p.get("deny")
    return False

def audit_nats(ctx: Ctx, path: Path) -> Dict[str, Any]:
    disp = ctx.display(path)
    base = path.parent
    d, lines, errors, includes = parse_hocon(read_text(path))
    ff: List[Dict[str, Any]] = []
    for n, e in errors[:10]:
        ff.append(finding("OMX-114", e, disp, n))
    has_secret = False
    authz = d.get("authorization")
    accounts = d.get("accounts") if isinstance(d.get("accounts"), dict) else {}
    operator = d.get("operator") or d.get("operators") or d.get("trusted") or d.get("trusted_keys")
    principals: List[Tuple[str, Dict[str, Any], str]] = []  # (where, user, lookup path)
    for u in _nats_users(authz):
        principals.append(("authorization.users", u, "authorization.users"))
    for an, ab in accounts.items():
        for u in _nats_users(ab):
            principals.append(("accounts." + an + ".users", u, "accounts." + an))
    auth_present = bool(principals) or bool(operator) or (isinstance(authz, dict) and
                                                           any(k in authz for k in ("token", "user", "password", "users", "auth_callout")))
    host = str(d.get("host", d.get("net", "0.0.0.0")))
    listen = d.get("listen")
    if listen is not None:
        host = split_hostport(str(listen))[0] or "0.0.0.0"
    exposed = not is_loopback(host)
    if not auth_present:
        ff.append(finding("OMX-090", "no authorization / accounts users / operator — client port " +
                          host + ":" + str(d.get("port", 4222)), disp, 0, severity="critical" if exposed else "high"))
    else:
        ff.append(finding("OMX-117", str(len(principals)) + " user(s)" + (", operator mode" if operator else ""), disp))
    if isinstance(authz, dict):
        tok = authz.get("token")
        if isinstance(tok, str) and tok and not _is_bcrypt(tok) and not _is_var(tok):
            has_secret = True
            ff.append(finding("OMX-094", "authorization.token " + mask(tok), disp, lno(lines, "authorization.token")))
        pw = authz.get("password")
        if isinstance(pw, str) and pw and not _is_bcrypt(pw) and not _is_var(pw):
            has_secret = True
            ff.append(finding("OMX-094", "authorization.user " + str(authz.get("user", "?")) + " password " + mask(pw),
                              disp, lno(lines, "authorization.password")))
        if _perm_allows_all(hget(authz, "default_permissions.publish")):
            ff.append(finding("OMX-097", "authorization.default_permissions.publish = >", disp,
                              lno(lines, "authorization.default_permissions")))
    for where, u, lp in principals:
        name = str(u.get("user", u.get("nkey", "?")))
        pw = u.get("password")
        if isinstance(pw, str) and pw and not _is_bcrypt(pw) and not _is_var(pw):
            has_secret = True
            ff.append(finding("OMX-094", where + ": user " + name + " password " + mask(pw), disp, lno(lines, lp)))
        perms = u.get("permissions")
        if isinstance(perms, dict) and _perm_allows_all(perms.get("publish")):
            ff.append(finding("OMX-097", where + ": user " + name + " publish >", disp, lno(lines, lp)))
    nau = d.get("no_auth_user")
    if nau:
        ff.append(finding("OMX-095", "no_auth_user = " + str(nau), disp, lno(lines, "no_auth_user")))
    tls = d.get("tls")
    if not isinstance(tls, dict):
        if exposed:
            ff.append(finding("OMX-091", "no tls {} block; client port on " + host, disp, 0))
    else:
        if truthy(tls.get("verify", False)) is not True and truthy(tls.get("verify_and_map", False)) is not True \
                and not tls.get("verify_cert_and_check_known_urls"):
            ff.append(finding("OMX-100", "tls.verify = " + str(tls.get("verify", "false (default)")), disp, lno(lines, "tls")))
        if isinstance(tls.get("key_file"), str):
            ff.extend(check_key_file(ctx, tls["key_file"], base, disp, lno(lines, "tls.key_file", "tls"), "key_file"))
        if tls.get("min_version") and weak_tls_versions(tls.get("min_version")):
            ff.append(finding("OMX-021", "tls.min_version = " + str(tls["min_version"]), disp, lno(lines, "tls.min_version")))
    # monitoring
    for k in ("http", "monitor_port", "http_port"):
        if k in d:
            v = str(d[k])
            h, _p = split_hostport(v)
            if k != "http" or re.fullmatch(r"\d+", v):
                h = str(d.get("http_host", host))
            if not is_loopback(h):
                ff.append(finding("OMX-092", k + " = " + v + " (host " + (h or "0.0.0.0") + ")", disp, lno(lines, k)))
    # cluster / leafnodes / websocket / gateway
    cl = d.get("cluster")
    if isinstance(cl, dict):
        if not isinstance(cl.get("authorization"), dict) and not isinstance(cl.get("tls"), dict):
            ff.append(finding("OMX-096", "cluster " + str(cl.get("listen", cl.get("port", "?"))) +
                              " without authorization or tls", disp, lno(lines, "cluster")))
        cpw = hget(cl, "authorization.password")
        if isinstance(cpw, str) and cpw and not _is_bcrypt(cpw) and not _is_var(cpw):
            has_secret = True
            ff.append(finding("OMX-094", "cluster.authorization password " + mask(cpw), disp, lno(lines, "cluster.authorization")))
        for r in cl.get("routes", []) if isinstance(cl.get("routes"), list) else []:
            m = re.match(r"nats(?:-route)?://([^:@/]+):([^@/]+)@", str(r))
            if m and not _is_var(m.group(2)):
                has_secret = True
                ff.append(finding("OMX-094", "cluster route credentials " + m.group(1) + ":" + mask(m.group(2)), disp,
                                  lno(lines, "cluster.routes")))
    lf = d.get("leafnodes")
    if isinstance(lf, dict) and not isinstance(lf.get("tls"), dict):
        ff.append(finding("OMX-099", "leafnodes block without tls", disp, lno(lines, "leafnodes")))
    ws = d.get("websocket")
    if isinstance(ws, dict) and truthy(ws.get("no_tls", False)) is True:
        h2 = str(ws.get("host", host))
        ff.append(finding("OMX-099", "websocket.no_tls = true (port " + str(ws.get("port", "?")) + ")", disp,
                          lno(lines, "websocket.no_tls", "websocket"), severity="medium" if not is_loopback(h2) else "low"))
    # limits
    js = d.get("jetstream")
    if js is not None and js is not False and truthy(scalar(js) if not isinstance(js, dict) else js.get("enabled", True)) is not False:
        jd = js if isinstance(js, dict) else {}
        if not any(k in jd for k in ("max_mem", "max_memory_store", "max_file", "max_file_store")):
            ff.append(finding("OMX-093", "jetstream enabled without max_mem / max_file", disp, lno(lines, "jetstream")))
    for an, ab in accounts.items():
        if isinstance(ab, dict) and (ab.get("jetstream") in (True, "enabled", "enable")):
            ff.append(finding("OMX-093", "account " + an + ": jetstream enabled without per-account limits", disp,
                              lno(lines, "accounts." + an), severity="low"))
    mp = d.get("max_payload")
    if mp is not None:
        sz = parse_size(mp)
        if sz is not None and sz > 8 * 1024 * 1024:
            ff.append(finding("OMX-028", "max_payload = " + str(mp), disp, lno(lines, "max_payload")))
    if truthy(d.get("trace", False)) or truthy(d.get("trace_verbose", False)):
        ff.append(finding("OMX-098", "trace = true", disp, lno(lines, "trace", "trace_verbose")))
    ff.extend(check_config_perms(path, disp, has_secret))
    return {"findings": ff, "summary": {"role": "NATS server", "client_host": host,
                                        "auth": "configured" if auth_present else "none",
                                        "tls": "yes" if isinstance(tls, dict) else "no",
                                        "accounts": len(accounts)}}
