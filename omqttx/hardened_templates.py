from __future__ import annotations

from typing import Dict, Optional, Tuple
import os
import re
import textwrap

from .finding_model import CATEGORIES, PRODUCTS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES   (@D@ = installation base directory)
#
# @BCRYPT_HASH@ marks where a bcrypt hash goes. Generate a fresh one for
# each user before deploying, e.g.  nats server passwd  (or
# htpasswd -bnBC 11 "" "<password>" | tr -d ':\n'), and never reuse a
# hash between users or installations.
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "mosquitto": ("mosquitto.conf", """# OMqttX hardened Mosquitto 2.x configuration
per_listener_settings false
allow_anonymous false
password_file @D@/mosquitto/passwd
acl_file @D@/mosquitto/acl
allow_zero_length_clientid false
max_packet_size 1048576
max_inflight_messages 20
max_queued_messages 1000
sys_interval 0
# loopback only (local tooling); devices use 8883 with TLS 1.2+ and mutual TLS
listener 1883 127.0.0.1
listener 8883 0.0.0.0
cafile @D@/mosquitto/certs/ca.crt
certfile @D@/mosquitto/certs/server.crt
keyfile @D@/mosquitto/certs/server.key
require_certificate true
tls_version tlsv1.2
max_connections 5000
persistence true
persistence_location @D@/mosquitto/data/
log_dest syslog
log_type error
log_type warning
log_type notice
log_type information
connection_messages true
log_timestamp true
"""),
    "acl": ("acl", """# OMqttX hardened ACL — default deny, per-client subtrees
# (no rules before the first `user` line => nothing for anonymous clients)
user ops-admin
topic readwrite site/#

user monitor
topic read $SYS/#

# every device may only touch its own subtree
pattern write devices/%u/telemetry/#
pattern read devices/%u/config/#
pattern read devices/%u/cmd/#
"""),
    "emqx": ("emqx.conf", """# OMqttX hardened EMQX 5.x configuration
node { name = "emqx@10.0.0.5", cookie = "@COOKIE@", data_dir = "data" }
dashboard {
  default_username = "ops-admin"
  default_password = "${EMQX_DASHBOARD__DEFAULT_PASSWORD}"
  listeners.http { enable = false }
  listeners.https {
    bind = "127.0.0.1:18084"
    ssl_options { certfile = "@D@/emqx/certs/cert.pem", keyfile = "@D@/emqx/certs/key.pem" }
  }
}
listeners.tcp.default { enable = false }
listeners.ws.default { enable = false }
listeners.ssl.default {
  bind = "0.0.0.0:8883"
  ssl_options {
    cacertfile = "@D@/emqx/certs/ca.pem"
    certfile = "@D@/emqx/certs/cert.pem"
    keyfile = "@D@/emqx/certs/key.pem"
    verify = verify_peer
    fail_if_no_peer_cert = true
    versions = ["tlsv1.3", "tlsv1.2"]
  }
}
authentication = [
  { mechanism = password_based, backend = built_in_database,
    password_hash_algorithm { name = pbkdf2, mac_fun = sha256, iterations = 4096 } }
]
authorization { no_match = deny, deny_action = disconnect, sources = [ { type = built_in_database } ] }
mqtt.max_packet_size = 1MB
log.console.level = warning
"""),
    "hivemq": ("config.xml", """<?xml version="1.0"?>
<!-- OMqttX hardened HiveMQ CE config. Also: touch extensions/hivemq-allow-all-extension/DISABLED
     and install hivemq-file-rbac-extension (or another authentication extension). -->
<hivemq>
  <listeners>
    <tls-tcp-listener>
      <port>8883</port>
      <bind-address>0.0.0.0</bind-address>
      <tls>
        <keystore><path>@D@/hivemq/conf/hivemq.jks</path><password>${ENV:KEYSTORE_PASS}</password>
          <private-key-password>${ENV:KEY_PASS}</private-key-password></keystore>
        <truststore><path>@D@/hivemq/conf/trust.jks</path><password>${ENV:TRUST_PASS}</password></truststore>
        <protocols><protocol>TLSv1.3</protocol><protocol>TLSv1.2</protocol></protocols>
        <client-authentication-mode>REQUIRED</client-authentication-mode>
      </tls>
    </tls-tcp-listener>
  </listeners>
  <mqtt><packets><max-packet-size>1048576</max-packet-size></packets></mqtt>
  </hivemq>
"""),
    "vernemq": ("vernemq.conf", """## OMqttX hardened VerneMQ configuration
allow_anonymous = off
distributed_cookie = @COOKIE@
plugins.vmq_acl = on
vmq_acl.acl_file = @D@/vernemq/vmq.acl
plugins.vmq_passwd = on
vmq_passwd.password_file = @D@/vernemq/vmq.passwd
listener.tcp.default = 127.0.0.1:1883
listener.ssl.default = 0.0.0.0:8883
listener.ssl.cafile = @D@/vernemq/certs/ca.pem
listener.ssl.certfile = @D@/vernemq/certs/cert.pem
listener.ssl.keyfile = @D@/vernemq/certs/key.pem
listener.ssl.require_certificate = on
listener.ssl.tls_version = tlsv1.2
listener.http.default = 127.0.0.1:8888
listener.vmqs.clustering = 10.0.0.5:44053
max_message_size = 1048576
allow_publish_during_netsplit = off
allow_register_during_netsplit = off
log.console.level = info
"""),
    "nats": ("nats-server.conf", """# OMqttX hardened NATS server configuration
# Replace every @BCRYPT_HASH@ with a fresh bcrypt hash before deploying.
# Generate one per user with:  nats server passwd
listen: 0.0.0.0:4222
http: "127.0.0.1:8222"
max_payload: 1MB
max_connections: 10000
tls { cert_file: "@D@/nats/certs/server.pem", key_file: "@D@/nats/certs/server-key.pem",
      ca_file: "@D@/nats/certs/ca.pem", verify: true }
accounts {
  APP: {
    users: [
      { user: sensor, password: "@BCRYPT_HASH@",
        permissions: { publish: ["telemetry.>"], subscribe: ["cmd.sensor.>"] } }
    ]
    jetstream: { max_mem: 512M, max_file: 10G }
  }
  SYS: { users: [ { user: sys, password: "@BCRYPT_HASH@" } ] }
}
system_account: SYS
jetstream { store_dir: "@D@/nats/js", max_mem: 1G, max_file: 20G }
cluster {
  name: c1
  listen: 10.0.0.5:6222
  tls { cert_file: "@D@/nats/certs/route.pem", key_file: "@D@/nats/certs/route-key.pem", ca_file: "@D@/nats/certs/ca.pem", verify: true }
  authorization { user: route, password: "@BCRYPT_HASH@" }
}
"""),
}

def template_text(which: str) -> str:
    def one(k: str) -> str:
        name, body = HARDENED_TEMPLATES[k]
        return ("# ── " + name + " " + "─" * 40 + "\n" + body.replace("@D@", "/etc").replace(
            "@COOKIE@", "CHANGE-ME-" + os.urandom(12).hex()))
    if which in HARDENED_TEMPLATES:
        return one(which)
    return "\n".join(one(k) for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OMX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + ("all brokers" if r["product"] == "all" else PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
