from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os
import shutil
import tempfile

from .identity_constants import __version__
from .acl_simulator import simulate_file, simulation_text
from .audit_scoring import audit_file, compute_score
from .config import CONFIG
from .exports import EXPORTERS
from .finding_model import PRODUCTS, sev_label
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers import Ctx
from .ui_primitives import err, info, ok, print_header, section, stamp

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "Br1dgeP@ss-DEMO-7781", "Plain-Sensor-Pass-2026", "R0uteS3cret-DEMO-5512", "AdminPlain-DEMO-9013",
    "AcctPlain-DEMO-9024", "KeyStoreDEMO-12345", "N4tsT0ken-DEMO-6631",
]

_DEMO_MOSQ_WEAK = """per_listener_settings true
listener 1883
allow_anonymous true

listener 8883
certfile @D@/certs/server.crt
keyfile @D@/certs/server.key
tls_version tlsv1
use_identity_as_username true
allow_anonymous false
password_file @D@/passwd
acl_file @D@/acl
listener 9001
protocol websockets
max_packet_size 0
log_type none
persistence true
persistence_location @D@/data/
connection uplink
address cloud.example.com:1883
remote_username plant7
remote_password Br1dgeP@ss-DEMO-7781
bridge_insecure true
topic # both 0
"""

_DEMO_PASSWD_WEAK = """sensor1:Plain-Sensor-Pass-2026
legacy:$6$S2FsdFNhbHQ=$T0xEU0hBNTEySGFzaFRoYXRJc0Zha2VGb3JEZW1vUHVycG9zZXM=
modern:$7$101$c2FsdHNhbHRzYWx0$ZGVtb2hhc2hkZW1vaGFzaGRlbW9oYXNoZGVtb2hhc2g=
"""

_DEMO_ACL_WEAK = """topic readwrite #
user alice
topic read #
topic read sensors/#
user ops
topic write #
pattern write dev-%u/#
pattern read $SYS/#
pattern write factory/+/cmd
topic readwrite a/#/b
"""

_DEMO_PASSWD_HARD = """ops-admin:$7$101$b3BzYWRtaW5zYWx0$b3BzYWRtaW5oYXNob3BzYWRtaW5oYXNob3BzYWRtaW4=
monitor:$7$101$bW9uaXRvcnNhbHQ=$bW9uaXRvcmhhc2htb25pdG9yaGFzaG1vbml0b3JoYXNo
sensor1:$7$101$c2Vuc29yMXNhbHQ=$c2Vuc29yMWhhc2hzZW5zb3IxaGFzaHNlbnNvcjFoYXNo
"""

_DEMO_EMQX_WEAK = """# weak EMQX 5 configuration (OMqttX demo)
node { name = "emqx@127.0.0.1", cookie = "emqxsecretcookie", data_dir = "data" }
dashboard { listeners.http { bind = 18083 }, default_username = "admin", default_password = "public" }
listeners.tcp.default { bind = "0.0.0.0:1883" }
listeners.ssl.default { enable = false }
listeners.ws.default { bind = "0.0.0.0:8083" }
authentication = []
authorization { no_match = allow, deny_action = ignore, sources = [ { type = file, path = "${EMQX_ETC_DIR}/acl.conf" } ] }
log.console.level = debug
mqtt.max_packet_size = 256MB
"""

_DEMO_EMQX_ACL = """%% shipped default
{allow, {username, {re, "^dashboard$"}}, subscribe, ["$SYS/#"]}.
{allow, {ipaddr, "127.0.0.1"}, all, ["$SYS/#", "#"]}.
{deny, all, subscribe, ["$SYS/#", {eq, "#"}]}.
{allow, all}.
"""

_DEMO_HIVEMQ_WEAK = """<?xml version="1.0"?>
<hivemq><listeners>
  <tcp-listener><port>1883</port><bind-address>0.0.0.0</bind-address></tcp-listener>
  <websocket-listener><port>8000</port><bind-address>0.0.0.0</bind-address><path>/mqtt</path></websocket-listener>
  <tls-tcp-listener><port>8883</port><bind-address>0.0.0.0</bind-address><tls>
    <keystore><path>@D@/hivemq/conf/hivemq.jks</path><password>KeyStoreDEMO-12345</password></keystore>
    <protocols><protocol>TLSv1.1</protocol><protocol>TLSv1.2</protocol></protocols>
    <client-authentication-mode>NONE</client-authentication-mode></tls></tls-tcp-listener>
  </listeners>
</hivemq>
"""

_DEMO_HIVEMQ_XXE = """<?xml version="1.0"?>
<!DOCTYPE hivemq [ <!ENTITY xxe SYSTEM "file:///etc/shadow"> ]>
<hivemq><listeners><tcp-listener><port>&xxe;</port></tcp-listener></listeners></hivemq>
"""

_DEMO_VMQ_WEAK = """## weak VerneMQ configuration (OMqttX demo)
allow_anonymous = on
distributed_cookie = vmq
plugins.vmq_acl = off
plugins.vmq_passwd = off
listener.tcp.default = 0.0.0.0:1883
listener.ws.default = 0.0.0.0:8080
listener.http.default = 0.0.0.0:8888
listener.vmq.clustering = 0.0.0.0:44053
max_message_size = 0
allow_publish_during_netsplit = on
log.console.level = debug
"""

_DEMO_NATS_WEAK = """# weak NATS configuration (OMqttX demo)
port: 4222
http: 8222
debug: true
trace: true
max_payload: 64MB
jetstream { store_dir: "@D@/js" }
cluster { name: c1, listen: 0.0.0.0:6222, routes: ["nats-route://ruser:R0uteS3cret-DEMO-5512@10.0.0.2:6222"] }
leafnodes { port: 7422 }
websocket { port: 8080, no_tls: true }
"""

_DEMO_NATS_USERS = """# NATS with plaintext users (OMqttX demo)
listen: 0.0.0.0:4222
authorization {
  token: "N4tsT0ken-DEMO-6631"
  users = [
    { user: admin, password: "AdminPlain-DEMO-9013", permissions: { publish: ">", subscribe: ">" } }
  ]
}
no_auth_user: admin
accounts {
  A: { users: [ { user: a, password: "AcctPlain-DEMO-9024" } ], jetstream: enabled }
  B: { users: [ { user: b, password: "$2a$11$W2zko751KUvVy59mUTWmpOdWjpEm5qhcCZRd05GjI/sSOT.xtiHyG" } ] }
}
"""

# expected detections: target key → [(rule, why)]
_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'mosquitto': [
        ('OMX-001', 'allow_anonymous true on 1883'), ('OMX-002', '1883 plaintext on all interfaces'),
        ('OMX-003', 'per_listener_settings: 9001 without security options'),
        ('OMX-008', 'anonymous listener without ACL'), ('OMX-019', 'websockets listener without TLS'),
        ('OMX-020', '8883 require_certificate false'), ('OMX-021', 'tls_version tlsv1'),
        ('OMX-022', 'use_identity_as_username without require_certificate'), ('OMX-005', 'password file mode 0644'),
        ('OMX-006', 'plaintext password entry'), ('OMX-007', 'legacy $6$ hash'),
        ('OMX-010', 'anonymous topic readwrite #'), ('OMX-011', 'ops topic write #'),
        ('OMX-012', 'alice topic read #'), ('OMX-013', 'pattern without %u/%c'),
        ('OMX-014', 'pattern dev-%u partial level'), ('OMX-015', 'pattern read $SYS/#'),
        ('OMX-016', 'alice sensors/# covered by #'), ('OMX-017', 'grants in anonymous section'),
        ('OMX-018', 'invalid filter a/#/b'), ('OMX-023', 'bridge without TLS'),
        ('OMX-024', 'bridge remote_password in clear text'), ('OMX-025', 'bridge_insecure true'),
        ('OMX-026', 'bridge topic # both'), ('OMX-027', 'persistence dir 0777'), ('OMX-028', 'max_packet_size 0'),
        ('OMX-029', 'log_type none'), ('OMX-031', '$SYS with anonymous'), ('OMX-110', 'config world-writable'),
        ('OMX-111', 'secret-bearing config world-readable'), ('OMX-112', 'server.key world-readable'),
    ],
    'emqx': [
        ('OMX-040', 'authentication = []'), ('OMX-041', 'no_match = allow'), ('OMX-042', 'dashboard admin/public'),
        ('OMX-043', 'node.cookie emqxsecretcookie'), ('OMX-044', 'ssl listener disabled'),
        ('OMX-045', 'acl.conf {allow, all}.'), ('OMX-046', 'dashboard http on all interfaces'),
        ('OMX-048', 'ws listener'), ('OMX-049', 'deny_action ignore'), ('OMX-051', 'debug log'),
        ('OMX-028', 'max_packet_size 256MB'),
    ],
    'hivemq': [
        ('OMX-060', 'allow-all extension active'), ('OMX-061', 'tcp-listener 0.0.0.0 without TLS'),
        ('OMX-062', 'client-authentication-mode NONE'), ('OMX-021', 'TLSv1.1 protocol'),
    ],
    'hivemq-xxe': [
        ('OMX-063', 'DOCTYPE / ENTITY refused'),
    ],
    'vernemq': [
        ('OMX-070', 'allow_anonymous = on'), ('OMX-043', 'distributed_cookie = vmq'), ('OMX-071', 'vmq_acl off'),
        ('OMX-044', 'tcp 0.0.0.0 without ssl'), ('OMX-048', 'ws listener'), ('OMX-072', 'http listener exposed'),
        ('OMX-096', 'cluster listener plaintext'), ('OMX-028', 'max_message_size 0'), ('OMX-074', 'netsplit publish'),
        ('OMX-051', 'debug logging'),
    ],
    'nats': [
        ('OMX-090', 'no authorization'), ('OMX-091', 'no tls'), ('OMX-092', 'monitor port exposed'),
        ('OMX-093', 'jetstream without limits'), ('OMX-094', 'route credentials in URL'),
        ('OMX-096', 'cluster without auth / tls'), ('OMX-098', 'trace logging'),
        ('OMX-099', 'websocket no_tls / leafnodes'), ('OMX-028', 'max_payload 64MB'),
    ],
    'nats-users': [
        ('OMX-094', 'plaintext password / token'), ('OMX-097', 'publish >'), ('OMX-095', 'no_auth_user'),
        ('OMX-093', 'account jetstream unlimited'),
    ],
}

# simulator cases: (acl key, user, action, topic, clientid, expected)
_DEMO_SIM: List[Tuple[str, str, str, str, Optional[str], bool]] = [
    ("weak", "anonymous", "publish", "factory/line1/cmd", None, True),
    ("weak", "alice", "publish", "sensors/x", None, False),
    ("weak", "alice", "publish", "factory/line1/cmd", None, True),
    ("weak", "ops", "write", "devices/plc7/cmd", None, True),
    ("weak", "alice", "subscribe", "$SYS/broker/uptime", None, True),
    ("hard", "sensor1", "publish", "devices/sensor1/telemetry/temp", None, True),
    ("hard", "sensor1", "publish", "devices/sensor2/telemetry/temp", None, False),
    ("hard", "sensor1", "subscribe", "devices/sensor1/cmd/#", None, True),
    ("hard", "sensor1", "subscribe", "#", None, False),
    ("hard", "sensor1", "subscribe", "$SYS/broker/uptime", None, False),
    ("hard", "anonymous", "publish", "devices/x/telemetry/t", None, False),
    ("hard", "monitor", "subscribe", "$SYS/broker/clients/connected", None, True),
    ("hard", "ops-admin", "publish", "site/a/b", None, True),
]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str], tag: str) -> None:
    if rep is None:
        err("report missing: " + tag)
        missed.append(tag)
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(tag + ":" + rid)

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    sub = lambda t, base: t.replace("@D@", str(base))  # noqa: E731
    c1, c2 = os.urandom(20).hex(), os.urandom(20).hex()
    _DEMO_SECRETS.extend([c1, c2])
    # ── weak set
    mq = w / "mosquitto"
    _demo_write(mq / "certs" / "server.crt", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(mq / "certs" / "server.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o644)
    _demo_write(mq / "passwd", _DEMO_PASSWD_WEAK, 0o644)
    _demo_write(mq / "acl", _DEMO_ACL_WEAK, 0o644)
    (mq / "data").mkdir(parents=True, exist_ok=True)
    os.chmod(mq / "data", 0o777)
    weak: Dict[str, Tuple[str, Path]] = {
        "mosquitto": ("mosquitto", _demo_write(mq / "mosquitto.conf", sub(_DEMO_MOSQ_WEAK, mq), 0o666)),
        "emqx": ("emqx", _demo_write(w / "emqx" / "emqx.conf", _DEMO_EMQX_WEAK, 0o644)),
        "hivemq": ("hivemq", _demo_write(w / "hivemq" / "conf" / "config.xml", sub(_DEMO_HIVEMQ_WEAK, w), 0o640)),
        "hivemq-xxe": ("hivemq", _demo_write(w / "hivemq-xxe" / "conf" / "config.xml", _DEMO_HIVEMQ_XXE, 0o640)),
        "vernemq": ("vernemq", _demo_write(w / "vernemq" / "vernemq.conf", _DEMO_VMQ_WEAK, 0o644)),
        "nats": ("nats", _demo_write(w / "nats" / "nats-server.conf", sub(_DEMO_NATS_WEAK, w / "nats"), 0o640)),
        "nats-users": ("nats", _demo_write(w / "nats-users" / "nats-server.conf", _DEMO_NATS_USERS, 0o640)),
    }
    _demo_write(w / "emqx" / "acl.conf", _DEMO_EMQX_ACL, 0o644)
    _demo_write(w / "hivemq" / "conf" / "hivemq.jks", "DEMO-KEYSTORE\n", 0o600)
    (w / "hivemq" / "extensions" / "hivemq-allow-all-extension").mkdir(parents=True, exist_ok=True)
    # ── hardened set
    cert = "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"
    for rel in ("mosquitto/certs/ca.crt", "mosquitto/certs/server.crt", "emqx/certs/ca.pem", "emqx/certs/cert.pem",
                "vernemq/certs/ca.pem", "vernemq/certs/cert.pem", "nats/certs/server.pem", "nats/certs/ca.pem",
                "nats/certs/route.pem"):
        _demo_write(h / rel, cert, 0o644)
    for rel in ("mosquitto/certs/server.key", "emqx/certs/key.pem", "vernemq/certs/key.pem",
                "nats/certs/server-key.pem", "nats/certs/route-key.pem", "hivemq/conf/hivemq.jks",
                "hivemq/conf/trust.jks"):
        _demo_write(h / rel, "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    _demo_write(h / "mosquitto" / "passwd", _DEMO_PASSWD_HARD, 0o600)
    _demo_write(h / "mosquitto" / "acl", HARDENED_TEMPLATES["acl"][1], 0o640)
    _demo_write(h / "vernemq" / "vmq.passwd", _DEMO_PASSWD_HARD, 0o600)
    _demo_write(h / "vernemq" / "vmq.acl", HARDENED_TEMPLATES["acl"][1], 0o640)
    (h / "mosquitto" / "data").mkdir(parents=True, exist_ok=True)
    os.chmod(h / "mosquitto" / "data", 0o700)
    for e in ("hivemq-allow-all-extension", "hivemq-file-rbac-extension"):
        (h / "hivemq" / "extensions" / e).mkdir(parents=True, exist_ok=True)
    _demo_write(h / "hivemq" / "extensions" / "hivemq-allow-all-extension" / "DISABLED", "", 0o644)
    t = HARDENED_TEMPLATES
    hard: Dict[str, Tuple[str, Path]] = {
        "mosquitto": ("mosquitto", _demo_write(h / "mosquitto" / "mosquitto.conf", sub(t["mosquitto"][1], h), 0o640)),
        "emqx": ("emqx", _demo_write(h / "emqx" / "emqx.conf", sub(t["emqx"][1], h).replace("@COOKIE@", c1), 0o640)),
        "hivemq": ("hivemq", _demo_write(h / "hivemq" / "conf" / "config.xml", sub(t["hivemq"][1], h), 0o640)),
        "vernemq": ("vernemq", _demo_write(h / "vernemq" / "vernemq.conf",
                                           sub(t["vernemq"][1], h).replace("@COOKIE@", c2), 0o640)),
        "nats": ("nats", _demo_write(h / "nats" / "nats-server.conf", sub(t["nats"][1], h), 0o640)),
    }
    return {"weak": weak, "hard": hard, "acl": {"weak": mq / "acl", "hard": h / "mosquitto" / "acl"}}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="omqttx-demo-"))
    saved = (CONFIG.get("show_secrets"), CONFIG.get("check_perms"), CONFIG.get("mosquitto_major"))
    CONFIG["show_secrets"], CONFIG["check_perms"], CONFIG["mosquitto_major"] = False, True, 2
    n_static = len(_DEMO_SECRETS)
    missed: List[str] = []
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        print_header("OMqttX self-test — weak configurations")
        weak_reports: Dict[str, Dict[str, Any]] = {}
        all_weak: List[Dict[str, Any]] = []
        for key, (kind, p) in built["weak"].items():
            rep = audit_file(kind, p, ctx)
            weak_reports[key] = rep
            all_weak.append(rep)
            section(key + "  (" + PRODUCTS[kind] + ")  score " + str(rep["score"]["score"]) + " grade " +
                    rep["score"]["grade"])
            _demo_check(rep, _DEMO_EXPECT.get(key, []), missed, key)
        print_header("ACL simulator")
        for which, user, act, topic, cid, exp in _DEMO_SIM:
            res = simulate_file(built["acl"][which], user, act, topic, cid)
            line = which + ": " + simulation_text(res)
            if res["allowed"] == exp:
                ok(line)
            else:
                err(line + "   (expected " + ("ALLOWED" if exp else "DENIED") + ")")
                missed.append("sim:" + which + ":" + user + ":" + topic)
        print_header("Hardened configurations")
        all_hard: List[Dict[str, Any]] = []
        for key, (kind, p) in built["hard"].items():
            rep = audit_file(kind, p, ctx)
            all_hard.append(rep)
            sc = rep["score"]
            bad = [f for f in rep["findings"] if f["severity"] in ("critical", "high")]
            rest = [f for f in rep["findings"] if f["severity"] in ("medium", "low")]
            msg = key + ": score " + str(sc["score"]) + " grade " + sc["grade"] + "  (" + str(len(bad)) + " crit/high, " + \
                str(len(rest)) + " medium/low)"
            if bad or sc["score"] < 85:
                err(msg)
                for f in bad + rest:
                    print("      " + sev_label(f["severity"]) + " " + f["rule"] + " " + f["title"] + " — " + f["evidence"])
                missed.append("hardened:" + key)
            else:
                ok(msg)
        print_header("Secret leakage check (all export formats)")
        res_all = {"tool": "OMqttX", "version": __version__, "generated": stamp(utc=True) + "Z", "root": None,
                   "reports": all_weak + all_hard,
                   "overall": compute_score([f for r in all_weak + all_hard for f in r["findings"]])}
        leaked = []
        for fmt, (fn, _ext) in EXPORTERS.items():
            out = fn(res_all)
            for s in _DEMO_SECRETS:
                if s in out:
                    leaked.append(fmt + ":" + s[:3] + "…")
        if leaked:
            err("secrets leaked in output: " + ", ".join(leaked))
            missed.append("leak")
        else:
            ok("no demo secret appears in TXT / MD / JSON / CSV / SARIF output (" + str(len(_DEMO_SECRETS)) + " checked)")
        total = sum(len(v) for v in _DEMO_EXPECT.values()) + len(_DEMO_SIM)
        print()
        if missed:
            err("Self-test FAILED — " + str(len(missed)) + " problem(s): " + ", ".join(missed[:12]))
            return 3
        ok("Self-test passed — " + str(total) + " detections / simulator answers confirmed, hardened set clean.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        del _DEMO_SECRETS[n_static:]
        CONFIG["show_secrets"], CONFIG["check_perms"], CONFIG["mosquitto_major"] = saved
        if not tmp.exists():
            info("temporary demo tree removed: " + str(tmp))
