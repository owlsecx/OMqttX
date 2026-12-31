from __future__ import annotations

from .presence import path_is_dir
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .path_helpers import Ctx, is_loopback, read_text
from .rule_catalogue import truthy

# ═══════════════════════════════════════════════════════════════
# ECLIPSE MOSQUITTO — mosquitto.conf parser
# ═══════════════════════════════════════════════════════════════


# Options that are per-listener when per_listener_settings is true (security options).
_MQ_SECURITY = {"allow_anonymous", "password_file", "acl_file", "auth_plugin", "plugin", "psk_file",
                "allow_zero_length_clientid", "auto_id_prefix", "plugin_opt", "auth_opt"}
# Options that always attach to the most recent listener.
_MQ_LISTENER = {"cafile", "capath", "certfile", "keyfile", "require_certificate", "tls_version", "ciphers",
                "ciphers_tls1.3", "use_identity_as_username", "use_subject_as_username", "protocol",
                "http_dir", "psk_hint", "socket_domain", "bind_interface", "mount_point", "max_connections",
                "crlfile", "dhparamfile", "tls_engine", "tls_keyform", "max_topic_alias", "use_username_as_clientid",
                "websockets_log_level", "websockets_headers_size"}
_MQ_BRIDGE = {"address", "addresses", "remote_username", "remote_password", "remote_clientid", "bridge_cafile",
              "bridge_capath", "bridge_certfile", "bridge_keyfile", "bridge_insecure", "bridge_tls_version",
              "bridge_identity", "bridge_psk", "bridge_protocol_version", "try_private", "cleansession",
              "start_type", "notifications", "keepalive_interval", "local_username", "local_password",
              "local_clientid", "round_robin", "bridge_alpn", "restart_timeout", "bridge_bind_address"}

class MqListener:
    def __init__(self, port: int, addr: str, line: int, implicit: bool = False) -> None:
        self.port, self.addr, self.line, self.implicit = port, addr, line, implicit
        self.opts: Dict[str, Tuple[str, int]] = {}
        self.sec: Dict[str, Tuple[str, int]] = {}

    def name(self) -> str:
        return ("default listener " if self.implicit else "listener ") + str(self.port) + \
               (" " + self.addr if self.addr else " (all interfaces)")

    def tls(self) -> bool:
        return ("certfile" in self.opts and "keyfile" in self.opts) or "psk_hint" in self.opts

    def ws(self) -> bool:
        return self.opts.get("protocol", ("mqtt", 0))[0].lower() == "websockets"

    def exposed(self) -> bool:
        if "bind_interface" in self.opts:
            return self.opts["bind_interface"][0] not in ("lo", "lo0")
        return not is_loopback(self.addr) and not self.addr.startswith("/")

class MqConf:
    def __init__(self) -> None:
        self.globals: Dict[str, Tuple[str, int, str]] = {}   # key → (value, line, file)
        self.multi: Dict[str, List[Tuple[str, int, str]]] = {}
        self.listeners: List[MqListener] = []
        self.default: Optional[MqListener] = None
        self.bridges: List[Dict[str, Any]] = []
        self.files: List[Path] = []
        self.sec_in_listener: List[Tuple[str, int, str]] = []
        self.sec_before_listener: List[Tuple[str, int, str]] = []
        self.errors: List[Tuple[str, int, str]] = []

    def get(self, k: str, d: str = "") -> str:
        return self.globals[k][0] if k in self.globals else d

    def pls(self) -> bool:
        return truthy(self.get("per_listener_settings", "false")) is True

def parse_mosquitto(ctx: Ctx, path: Path, conf: Optional[MqConf] = None, depth: int = 0) -> MqConf:
    conf = conf or MqConf()
    conf.files.append(path)
    disp = ctx.display(path)
    text = read_text(path)
    cur: Optional[MqListener] = conf.listeners[-1] if conf.listeners else None
    bridge: Optional[Dict[str, Any]] = conf.bridges[-1] if conf.bridges else None
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(None, 1)
        k = parts[0].lower()
        v = parts[1].strip() if len(parts) > 1 else ""
        if k == "listener":
            sp = v.split()
            if not sp or not sp[0].isdigit():
                conf.errors.append(("listener without port", n, disp))
                continue
            cur = MqListener(int(sp[0]), sp[1] if len(sp) > 1 else "", n)
            cur.opts["_file"] = (disp, n)
            conf.listeners.append(cur)
            bridge = None
            continue
        if k == "connection":
            bridge = {"name": v, "line": n, "file": disp, "opts": {}, "topics": []}
            conf.bridges.append(bridge)
            continue
        if k == "include_dir":
            d = ctx.real(v, path.parent)
            if depth < 4 and path_is_dir(d):
                for f in sorted(d.glob("*.conf")):
                    try:
                        parse_mosquitto(ctx, f, conf, depth + 1)
                    except OSError as e:
                        conf.errors.append((str(e), 0, ctx.display(f)))
                cur = conf.listeners[-1] if conf.listeners else cur
                bridge = conf.bridges[-1] if conf.bridges else bridge
            else:
                conf.errors.append(("include_dir " + v + " not found", n, disp))
            continue
        if bridge is not None and (k in _MQ_BRIDGE or k == "topic"):
            if k == "topic":
                bridge["topics"].append((v, n))
            else:
                bridge["opts"][k] = (v, n)
            continue
        if k in ("port", "bind_address"):
            if conf.default is None:
                conf.default = MqListener(1883, "", n, implicit=True)
            if k == "port" and v.isdigit():
                conf.default.port = int(v)
            elif k == "bind_address":
                conf.default.addr = v
            continue
        if k in _MQ_SECURITY:
            target = cur
            if cur is None:
                conf.sec_before_listener.append((k, n, disp))
            else:
                conf.sec_in_listener.append((k, n, disp))
            conf.globals[k] = (v, n, disp)  # effective globally when per_listener_settings false
            conf.multi.setdefault(k, []).append((v, n, disp))
            if target is not None:
                target.sec[k] = (v, n)
            else:
                if conf.default is None:
                    conf.default = MqListener(1883, "", n, implicit=True)
                    conf.default.port = -1 if not conf.listeners else 1883
                conf.default.sec[k] = (v, n)
            continue
        if k in _MQ_LISTENER:
            target = cur
            if target is None:
                if conf.default is None:
                    conf.default = MqListener(1883, "", n, implicit=True)
                target = conf.default
            target.opts[k] = (v, n)
            continue
        conf.globals[k] = (v, n, disp)
        conf.multi.setdefault(k, []).append((v, n, disp))
    return conf

def mq_effective_listeners(conf: MqConf, major: int) -> List[MqListener]:
    out = list(conf.listeners)
    d = conf.default
    if d is not None and d.port != -1:
        if d.port == 0:
            d.port = 1883
        out.insert(0, d)
    elif not conf.listeners:
        # no listener at all: Mosquitto 2 listens on loopback only; 1.x on all interfaces
        d2 = MqListener(1883, "127.0.0.1" if major >= 2 else "", 0, implicit=True)
        if d is not None:
            d2.sec, d2.opts = d.sec, d.opts
        out.insert(0, d2)
    elif d is not None and d.port == -1:
        # security options before the first listener with per_listener_settings true apply to no listener
        pass
    return out

def mq_sec(conf: MqConf, lst: MqListener, key: str) -> Optional[Tuple[str, int]]:
    if conf.pls():
        return lst.sec.get(key)
    g = conf.globals.get(key)
    return (g[0], g[1]) if g else None
