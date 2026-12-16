from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import re

from .acl_analyser import audit_acl_file
from .password_file import audit_password_file
from .path_helpers import Ctx, check_config_perms, check_key_file, is_loopback, read_text, split_hostport, weak_tls_versions
from .rule_catalogue import finding, mask, truthy

# ═══════════════════════════════════════════════════════════════
# VERNEMQ — vernemq.conf (cuttlefish key = value)
# ═══════════════════════════════════════════════════════════════


def parse_kv(text: str) -> Tuple[Dict[str, Tuple[str, int]], List[Tuple[int, str]]]:
    out: Dict[str, Tuple[str, int]] = {}
    errs: List[Tuple[int, str]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        if "=" not in ln:
            errs.append((n, "expected key = value"))
            continue
        k, _, v = ln.partition("=")
        out[k.strip()] = (v.strip(), n)
    return out, errs

_VMQ_LISTENER = re.compile(r"^listener\.(tcp|ssl|ws|wss|http|https|vmq|vmqs)\.([A-Za-z0-9_\-]+)$")

def audit_vernemq(ctx: Ctx, path: Path) -> Dict[str, Any]:
    disp = ctx.display(path)
    base = path.parent
    kv, errs = parse_kv(read_text(path))
    ff: List[Dict[str, Any]] = []
    for n, e in errs[:10]:
        ff.append(finding("OMX-114", e, disp, n))
    g = lambda k, d="": kv[k][0] if k in kv else d  # noqa: E731
    gl = lambda k: kv[k][1] if k in kv else 0       # noqa: E731
    has_secret = False
    anon = truthy(g("allow_anonymous", "off")) is True
    if anon:
        ff.append(finding("OMX-070", "allow_anonymous = " + g("allow_anonymous"), disp, gl("allow_anonymous")))
    acl_on = truthy(g("plugins.vmq_acl", "on")) is not False
    other_authz = [k for k in kv if re.fullmatch(r"plugins\.(vmq_diversity|vmq_webhooks|[a-z0-9_]+auth[a-z0-9_]*)", k)
                   and truthy(kv[k][0])]
    if not acl_on and not other_authz:
        ff.append(finding("OMX-071", "plugins.vmq_acl = off and no other authorisation plugin", disp, gl("plugins.vmq_acl"),
                          severity="critical" if anon else "high"))
    if acl_on:
        af = g("vmq_acl.acl_file", "")
        if af:
            f2, _st = audit_acl_file(ctx, af, base, disp, gl("vmq_acl.acl_file"), anon)
            ff.extend(f2)
    pw_on = truthy(g("plugins.vmq_passwd", "on")) is not False
    if pw_on and g("vmq_passwd.password_file", ""):
        f2, _st = audit_password_file(ctx, g("vmq_passwd.password_file"), base, disp, gl("vmq_passwd.password_file"))
        ff.extend(f2)
    if not anon and not pw_on and not other_authz:
        ff.append(finding("OMX-033", "allow_anonymous off and vmq_passwd disabled", disp, gl("plugins.vmq_passwd")))
    if not anon and (pw_on or other_authz):
        ff.append(finding("OMX-117", "allow_anonymous off; " + ("vmq_passwd" if pw_on else other_authz[0]), disp))
    ck = g("distributed_cookie", "")
    if not ck or ck == "vmq":
        ff.append(finding("OMX-043", "distributed_cookie = " + (ck or "unset (→ vmq)"), disp, gl("distributed_cookie")))
    else:
        has_secret = True
        if len(ck) < 16:
            ff.append(finding("OMX-043", "distributed_cookie is short: " + mask(ck), disp, gl("distributed_cookie"),
                              severity="medium", title="Weak Erlang distribution cookie"))
    listeners: List[Tuple[str, str, str, int]] = []
    for k, (v, n) in kv.items():
        m = _VMQ_LISTENER.match(k)
        if m and re.fullmatch(r"[\w.\-\[\]:]*:\d+", v):
            listeners.append((m.group(1), m.group(2), v, n))
    if not listeners:
        listeners = [("tcp", "default", "127.0.0.1:1883", 0)]
    has_tls = any(t in ("ssl", "wss", "https") for t, _, _, _ in listeners)
    for typ, name, val, n in listeners:
        host, _port = split_hostport(val)
        ex = not is_loopback(host)
        lid = "listener." + typ + "." + name
        if typ == "tcp" and ex:
            ff.append(finding("OMX-044", lid + " = " + val + ("" if has_tls else " and no ssl listener"), disp, n,
                              severity="high" if not has_tls else "medium",
                              title=None if not has_tls else "Plain TCP MQTT listener exposed alongside TLS"))
        elif typ == "ws" and ex:
            ff.append(finding("OMX-048", lid + " = " + val, disp, n))
        elif typ in ("http",) and ex:
            ff.append(finding("OMX-072", lid + " = " + val + " (status / metrics / API)", disp, n))
        elif typ == "vmq" and ex:
            ff.append(finding("OMX-096", lid + " = " + val + " (cluster traffic unencrypted; use vmqs)", disp, n,
                              severity="medium"))
        elif typ in ("ssl", "wss", "vmqs", "https"):
            rc = g(lid + ".require_certificate", g("listener." + typ + ".require_certificate", "off"))
            if truthy(rc) is not True and typ in ("ssl", "wss"):
                ff.append(finding("OMX-073", lid + ".require_certificate = " + rc, disp, gl(lid + ".require_certificate") or n,
                                  severity="medium" if anon else "low"))
            tv = g(lid + ".tls_version", g("listener." + typ + ".tls_version", ""))
            if tv and weak_tls_versions(tv):
                ff.append(finding("OMX-021", lid + ".tls_version = " + tv, disp,
                                  gl(lid + ".tls_version") or gl("listener." + typ + ".tls_version")))
            for kk in (lid + ".keyfile", "listener." + typ + ".keyfile"):
                if kk in kv:
                    ff.extend(check_key_file(ctx, kv[kk][0], base, disp, kv[kk][1], "keyfile"))
                    break
    mms = g("max_message_size", "0")
    if mms.strip() == "0":
        ff.append(finding("OMX-028", "max_message_size = 0" + ("" if "max_message_size" in kv else " (default)"),
                          disp, gl("max_message_size")))
    for k in ("allow_publish_during_netsplit", "allow_register_during_netsplit"):
        if truthy(g(k, "off")):
            ff.append(finding("OMX-074", k + " = on", disp, gl(k)))
    if g("log.console.level", "").lower() == "debug":
        ff.append(finding("OMX-051", "log.console.level = debug", disp, gl("log.console.level")))
    ff.extend(check_config_perms(path, disp, has_secret))
    return {"findings": ff, "summary": {"role": "VerneMQ broker", "listeners": len(listeners),
                                        "anonymous": "allowed" if anon else "disabled",
                                        "vmq_acl": "on" if acl_on else "off"}}
