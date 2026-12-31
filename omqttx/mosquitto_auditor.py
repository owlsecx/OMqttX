from __future__ import annotations

from .presence import path_exists
from pathlib import Path
from typing import Any, Dict, List, Set

from .acl_analyser import audit_acl_file
from .config import CONFIG
from .mosquitto_parser import mq_effective_listeners, mq_sec, parse_mosquitto
from .password_file import audit_password_file
from .path_helpers import Ctx, check_config_perms, check_key_file, is_group_writable, is_world_readable, is_world_writable, mode_str, weak_tls_versions
from .rule_catalogue import finding, mask, truthy

# ═══════════════════════════════════════════════════════════════
# ECLIPSE MOSQUITTO — auditor
# ═══════════════════════════════════════════════════════════════


def audit_mosquitto(ctx: Ctx, path: Path) -> Dict[str, Any]:
    disp = ctx.display(path)
    ff: List[Dict[str, Any]] = []
    major = int(CONFIG.get("mosquitto_major", 2) or 2)
    conf = parse_mosquitto(ctx, path)
    base = path.parent
    for e, n, f in conf.errors:
        ff.append(finding("OMX-114", e, f, n))
    lsts = mq_effective_listeners(conf, major)
    anon_any = False
    authed_any = False
    acl_files_done: Set[str] = set()
    pw_done: Set[str] = set()
    summary: Dict[str, Any] = {"role": "Mosquitto " + str(major) + ".x broker",
                               "per_listener_settings": conf.pls(), "listeners": len(lsts),
                               "bridges": len(conf.bridges)}
    # per_listener_settings pitfalls
    if conf.pls():
        for lst in lsts:
            if not lst.sec and not lst.implicit:
                ff.append(finding("OMX-003", lst.name() + " has no allow_anonymous / password_file / acl_file "
                                  "of its own (per_listener_settings true)", disp, lst.line))
        if conf.default is not None and conf.default.port == -1 and conf.sec_before_listener:
            k, n, f = conf.sec_before_listener[0]
            ff.append(finding("OMX-003", "'" + k + "' before the first listener applies to no listener when "
                              "per_listener_settings true", f, n))
    elif conf.sec_in_listener and len(lsts) > 1:
        k, n, f = conf.sec_in_listener[0]
        ff.append(finding("OMX-003", "'" + k + "' written inside a listener block applies to ALL listeners "
                          "(per_listener_settings false)", f, n, severity="low"))
    tls_ok = True
    for lst in lsts:
        an = mq_sec(conf, lst, "allow_anonymous")
        anon = truthy(an[0]) if an else (major < 2)
        pwf = mq_sec(conf, lst, "password_file")
        plug = mq_sec(conf, lst, "plugin") or mq_sec(conf, lst, "auth_plugin")
        psk = mq_sec(conf, lst, "psk_file")
        aclf = mq_sec(conf, lst, "acl_file")
        exposed = lst.exposed()
        where = lst.name()
        ln = an[1] if an else lst.line
        if anon:
            anon_any = True
            sev = "critical" if exposed else "medium"
            ev = where + ": allow_anonymous " + ("true" if an else "unset (Mosquitto 1.x default true)")
            ff.append(finding("OMX-001", ev, disp, ln, severity=sev))
        elif not pwf and not plug and not psk and not truthy(lst.opts.get("use_identity_as_username", ("", 0))[0]) \
                and not truthy(lst.opts.get("use_subject_as_username", ("", 0))[0]):
            ff.append(finding("OMX-033", where, disp, lst.line))
        if pwf or plug or psk:
            authed_any = True
        if pwf and pwf[0] not in pw_done:
            pw_done.add(pwf[0])
            pf, st = audit_password_file(ctx, pwf[0], base, disp, pwf[1])
            ff.extend(pf)
            summary["password_users"] = st.get("users", 0)
        if (pwf or plug or psk or anon) and not aclf and not plug:
            sev = "high" if not anon else "critical" if exposed else "high"
            ff.append(finding("OMX-008", where + ": no acl_file / plugin" + (" and anonymous allowed" if anon else ""),
                              disp, lst.line, severity=sev))
        if aclf and aclf[0] not in acl_files_done:
            acl_files_done.add(aclf[0])
            af, st = audit_acl_file(ctx, aclf[0], base, disp, aclf[1], anon)
            ff.extend(af)
            summary["acl_rules"] = st.get("entries", 0)
        # transport
        tls = lst.tls()
        if exposed and not tls:
            tls_ok = False
            if lst.ws():
                ff.append(finding("OMX-019", where + " protocol websockets without certfile/keyfile", disp, lst.line))
            else:
                ff.append(finding("OMX-002", where + " plain MQTT", disp, lst.line))
        elif lst.ws() and not tls:
            ff.append(finding("OMX-019", where + " (loopback)", disp, lst.line, severity="low"))
        if tls:
            rc = truthy(lst.opts.get("require_certificate", ("false", 0))[0])
            if not rc:
                sev = "medium" if (anon or not (pwf or plug)) else "low"
                ff.append(finding("OMX-020", where + ": require_certificate " +
                                  lst.opts.get("require_certificate", ("false (default)", 0))[0], disp,
                                  lst.opts.get("require_certificate", ("", lst.line))[1] or lst.line, severity=sev))
            if "tls_version" in lst.opts:
                wv = weak_tls_versions(lst.opts["tls_version"][0])
                if wv:
                    ff.append(finding("OMX-021", where + ": tls_version " + lst.opts["tls_version"][0], disp,
                                      lst.opts["tls_version"][1]))
            for k in ("use_identity_as_username", "use_subject_as_username"):
                if truthy(lst.opts.get(k, ("", 0))[0]) and not rc:
                    ff.append(finding("OMX-022", where + ": " + k + " true without require_certificate true",
                                      disp, lst.opts[k][1]))
            for k in ("cafile", "certfile", "keyfile", "crlfile"):
                if k in lst.opts:
                    ff.extend(check_key_file(ctx, lst.opts[k][0], base, disp, lst.opts[k][1], k))
        z = mq_sec(conf, lst, "allow_zero_length_clientid")
        if z and truthy(z[0]) and exposed:
            ff.append(finding("OMX-032", where + ": allow_zero_length_clientid true", disp, z[1]))
    if not anon_any and authed_any and not [f for f in ff if f["rule"] in ("OMX-008", "OMX-009")]:
        ff.append(finding("OMX-034", "anonymous disabled; password / plugin authentication and ACLs configured", disp))
    if tls_ok and any(l.exposed() for l in lsts):
        ff.append(finding("OMX-035", "all exposed listeners use TLS", disp))
    # bridges
    has_secret = False
    for b in conf.bridges:
        o = b["opts"]
        bname = "bridge '" + b["name"] + "'"
        if not any(k in o for k in ("bridge_cafile", "bridge_capath", "bridge_psk")):
            addr = o.get("address", o.get("addresses", ("?", 0)))[0]
            ff.append(finding("OMX-023", bname + " → " + addr + " without bridge_cafile", b["file"], b["line"]))
        if "remote_password" in o:
            has_secret = True
            ff.append(finding("OMX-024", bname + ": remote_username " + o.get("remote_username", ("?", 0))[0] +
                              " remote_password " + mask(o["remote_password"][0]), b["file"], o["remote_password"][1]))
        if truthy(o.get("bridge_insecure", ("false", 0))[0]):
            ff.append(finding("OMX-025", bname + ": bridge_insecure true", b["file"], o["bridge_insecure"][1]))
        if "bridge_tls_version" in o and weak_tls_versions(o["bridge_tls_version"][0]):
            ff.append(finding("OMX-021", bname + ": bridge_tls_version " + o["bridge_tls_version"][0], b["file"],
                              o["bridge_tls_version"][1]))
        for t, n in b["topics"]:
            tp = t.split()
            if tp and tp[0] in ("#", "+/#") and (len(tp) < 2 or tp[1].lower() in ("both", "out", "in")):
                d = tp[1].lower() if len(tp) > 1 else "out"
                ff.append(finding("OMX-026", bname + ": topic " + t, b["file"], n,
                                  severity="medium" if d == "both" else "low"))
        if "bridge_keyfile" in o:
            ff.extend(check_key_file(ctx, o["bridge_keyfile"][0], base, b["file"], o["bridge_keyfile"][1], "keyfile"))
    # persistence
    if truthy(conf.get("persistence", "false")):
        loc = conf.get("persistence_location", "")
        if loc and CONFIG.get("check_perms", True):
            rp = ctx.real(loc, base)
            if path_exists(rp) and (is_world_readable(rp) or is_world_writable(rp) or is_group_writable(rp)):
                ff.append(finding("OMX-027", "persistence_location " + loc + " mode " + mode_str(rp), disp,
                                  conf.globals["persistence_location"][1]))
    # limits / logging
    mps = conf.get("max_packet_size", "")
    if mps.strip() in ("", "0"):
        ff.append(finding("OMX-028", "max_packet_size " + (mps or "unset") + " (up to 256 MB accepted)", disp,
                          conf.globals.get("max_packet_size", ("", 0, ""))[1]))
    lt = [v for v, _n, _f in conf.multi.get("log_type", [])]
    if lt and all(x.strip().lower() == "none" for x in lt):
        ff.append(finding("OMX-029", "log_type none", disp, conf.globals["log_type"][1]))
    if any(x.strip().lower() in ("all", "debug") for x in lt):
        ff.append(finding("OMX-051", "log_type " + ", ".join(lt), disp, conf.globals["log_type"][1]))
    si = conf.get("sys_interval", "10")
    if anon_any and si.strip() not in ("0",):
        ff.append(finding("OMX-031", "sys_interval " + si + (" (default)" if "sys_interval" not in conf.globals else ""),
                          disp, conf.globals.get("sys_interval", ("", 0, ""))[1]))
    for f in conf.files:
        ff.extend(check_config_perms(f, ctx.display(f), has_secret))
    summary["anonymous"] = "allowed" if anon_any else "disabled"
    return {"findings": ff, "summary": summary}
