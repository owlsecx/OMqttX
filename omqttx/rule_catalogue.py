from __future__ import annotations

from typing import Any, Dict, Optional

from .config import CONFIG
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (CWE + MITRE ATT&CK / ATT&CK for ICS)
# ═══════════════════════════════════════════════════════════════


# Compact rule database, one rule per line:
#   ID|category|severity|CWE|ATT&CK|product|title|why it matters|remediation
# Parsed once at import time into RULES (id → metadata).
_RULE_DB = r"""
OMX-001|auth|critical|CWE-306|T1078 / ICS T0859|mosquitto|Anonymous clients allowed on a listener|allow_anonymous is true (explicitly, or by default on Mosquitto 1.x) for a listener. Any client that reaches the port can connect without credentials and — unless an ACL restricts the anonymous section — publish commands to actuators or subscribe to every telemetry topic.|Set allow_anonymous false on every listener and configure password_file (mosquitto_passwd), a TLS client certificate identity or an auth plugin.
OMX-002|exposure|high|CWE-319|T1040 / ICS T0842|mosquitto|Plain MQTT listener on all interfaces without TLS|A listener (typically 1883) is bound to every interface and does not use TLS. Usernames, passwords and all payloads cross the network in clear text and can be sniffed or modified in transit.|Bind plain listeners to 127.0.0.1 only and expose 8883 with certfile / keyfile / cafile and tls_version tlsv1.2 or newer.
OMX-003|auth|medium|CWE-1188|T1078|mosquitto|per_listener_settings pitfall|With per_listener_settings true every listener needs its own allow_anonymous / password_file / acl_file — a listener without them silently falls back to built-in defaults. With it false (the default) security options written inside a listener block apply to ALL listeners, which is rarely what the author intended.|Either keep per_listener_settings false and declare security options once at the top, or set it true and repeat allow_anonymous false + password_file + acl_file under every listener.
OMX-004|auth|high|CWE-287|T1078|mosquitto|Referenced password file missing|password_file points to a path that does not exist. Mosquitto refuses to start or, with a plugin chain, authentication silently degrades.|Create the file with `mosquitto_passwd -c` and fix the path.
OMX-005|perms|high|CWE-732|T1552.001|mosquitto|Password file readable by group / other users|The broker password file is group- or world-readable; any local user can copy the hashes for offline cracking (or read plaintext entries).|chown mosquitto:mosquitto and chmod 0600 (0640 root:mosquitto) the password file.
OMX-006|secrets|critical|CWE-256|T1552.001 / ICS T0812|mosquitto|Plaintext password in broker password file|One or more user:password lines are stored without a hash. Mosquitto only hashes files processed by `mosquitto_passwd -U`; plaintext entries are directly reusable credentials.|Run `mosquitto_passwd -U <file>` to hash all entries, then rotate the exposed passwords.
OMX-007|secrets|medium|CWE-916|T1110.002|mosquitto|Legacy $6$ (single-round SHA-512) password hash|Entries hashed by Mosquitto 1.x use a single salted SHA-512 round ($6$) — fast to crack on GPUs.|Re-create the entries with Mosquitto 2.x mosquitto_passwd which uses PBKDF2-SHA512 ($7$, 101 iterations+).
OMX-008|acl|high|CWE-862|T1565 / ICS T0855|mosquitto|No ACL — every authenticated client may read and write all topics|Authentication is configured but no acl_file or authorisation plugin is set. Any valid account (e.g. a compromised sensor) may publish to command topics of other devices and read all data.|Configure acl_file with per-user / pattern rules (e.g. pattern readwrite devices/%u/#) or an ACL plugin.
OMX-009|acl|high|CWE-862|T1565|mosquitto|Referenced ACL file missing|acl_file points to a path that does not exist; authorisation is not what the configuration suggests.|Deploy the ACL file or fix the path.
OMX-010|acl|critical|CWE-285|T1565.002 / ICS T0855|all|Wildcard # write granted to anonymous or all users|A `topic write/readwrite #` line in the anonymous section, or a `pattern write/readwrite #`, lets every client publish to every topic — including actuator / command topics and retained messages.|Remove the wildcard grant; give each client write access only to its own subtree, e.g. `pattern write devices/%c/telemetry/#`.
OMX-011|acl|high|CWE-269|T1565.002 / ICS T0855|all|User granted write on # (publish to every topic)|A named user may publish to every topic. If that account is shared or compromised the attacker can command any device and overwrite retained state.|Restrict the user to the topic prefixes it actually needs; reserve broad write for a tightly controlled admin identity using mTLS.
OMX-012|acl|medium|CWE-200|T1040 / ICS T0801|all|Subscription to # granted (read every topic)|Read access on # exposes every device's telemetry, credentials sent in payloads and retained configuration messages.|Grant read only on required subtrees; isolate tenants / sites under separate prefixes.
OMX-013|acl|medium|CWE-284|T1078|all|ACL pattern without %u / %c applies identically to every client|A `pattern` rule that contains no %u or %c substitution is a global grant for all clients (including anonymous ones when allowed) — usually meant to be a per-user `topic` rule.|Use `topic` under the intended `user`, or add %u / %c so the rule is client-scoped.
OMX-014|acl|high|CWE-1220|T1078|all|ACL pattern %u / %c misuse breaks client isolation|The substitution is not a full topic level (e.g. dev-%u/#), is preceded by a wildcard (+/%c, #) or uses an unknown token. Clients whose name is a prefix / suffix of another — or chosen freely through client ids — can reach other clients' topics.|Use substitutions as whole levels only, e.g. `pattern readwrite devices/%u/#`, and pair %c rules with use_username_as_clientid or certificate identities.
OMX-015|acl|medium|CWE-200|T1082 / ICS T0888|all|$SYS broker telemetry exposed to anonymous / all clients|$SYS/# reveals broker version, uptime, client counts and load — reconnaissance data that helps targeting known broker vulnerabilities.|Grant $SYS/# read only to monitoring identities; set sys_interval 0 if unused.
OMX-016|acl|low|CWE-710||all|Overlapping / redundant ACL grants|A grant is fully covered by a broader grant for the same principal (or a global pattern). The narrower rule gives a false impression of least privilege.|Remove the broad grant (preferred) or the redundant narrow one.
OMX-017|acl|medium|CWE-284|T1078 / ICS T0859|all|ACL grants in the anonymous section|`topic` lines that appear before the first `user` line apply to anonymous (unauthenticated) clients.|Move the lines under an explicit user or delete them; keep allow_anonymous false.
OMX-018|parser|low|CWE-1286||all|Invalid ACL line|The ACL line is not understood by the broker (bad access keyword, invalid topic filter such as "#" not in the last level). Mosquitto refuses to load or ignores it.|Fix the syntax: `topic [read/write/readwrite/deny] <filter>`.
OMX-019|tls|high|CWE-319|T1040 / ICS T0842|mosquitto|WebSockets listener without TLS|A `protocol websockets` listener has no certfile / keyfile; browsers and dashboards send credentials over ws:// in clear text and the port is often exposed through reverse proxies by mistake.|Serve WebSockets as wss:// (certfile/keyfile) or bind it to 127.0.0.1 behind a TLS reverse proxy.
OMX-020|tls|medium|CWE-295|T1557 / ICS T0830|all|TLS listener does not require client certificates|require_certificate is false (default): the TLS channel is encrypted but clients are not authenticated by certificate. Combined with weak passwords or anonymous access this is weak device identity.|Set require_certificate true with cafile for device fleets; use use_identity_as_username for identity.
OMX-021|tls|high|CWE-327|T1600 / ICS T0830|all|Legacy TLS version allowed (TLS 1.0 / 1.1)|tls_version / versions permits TLS 1.0 or 1.1, deprecated by RFC 8996 and vulnerable to downgrade attacks.|Use tls_version tlsv1.2 (or tlsv1.3) and modern ciphers.
OMX-022|auth|high|CWE-287|T1078|mosquitto|Certificate identity used as username without requiring a certificate|use_identity_as_username / use_subject_as_username is set but require_certificate is not true — identity mapping is unreliable and may fall back to client-supplied usernames.|Set require_certificate true on the same listener.
OMX-023|bridge|high|CWE-319|T1040 / ICS T0842|mosquitto|Bridge connection without TLS|A `connection` bridge has no bridge_cafile / bridge_capath / PSK: bridged traffic (often between sites or to the cloud) and the remote credentials travel in clear text.|Configure bridge_cafile, bridge_certfile / bridge_keyfile and port 8883 on the remote.
OMX-024|secrets|high|CWE-260|T1552.001|mosquitto|Cleartext remote credentials stored in bridge configuration|remote_password (or a bridge PSK) is written in mosquitto.conf in clear text. Anyone able to read the configuration can impersonate the bridge on the remote broker.|Prefer certificate authentication for bridges; otherwise restrict the file to 0640 root:mosquitto and rotate the password regularly.
OMX-025|bridge|medium|CWE-295|T1557 / ICS T0830|mosquitto|Bridge certificate verification disabled (bridge_insecure)|bridge_insecure true disables remote hostname verification — any certificate signed by the CA (or any MITM with one) is accepted.|Set bridge_insecure false.
OMX-026|bridge|medium|CWE-668|T1565|mosquitto|Bridge forwards every topic in both directions|`topic # both` mirrors the entire namespace between brokers: a compromise on one side commands devices on the other, and all data is exfiltrated.|Bridge only the required prefixes with explicit in / out direction.
OMX-027|perms|medium|CWE-732|T1565.001|mosquitto|Persistence location writable / readable by other users|persistence_location (mosquitto.db with retained messages and session state) is group/world accessible: local users can read retained messages or tamper with stored state.|chown mosquitto:mosquitto and chmod 0700 the persistence directory.
OMX-028|limits|low|CWE-770|T1499 / ICS T0814|all|No maximum packet / message size|max_packet_size 0 / unset (Mosquitto allows up to 256 MB) or an equivalent unlimited setting lets a single client exhaust broker memory.|Set a realistic maximum (e.g. max_packet_size 1048576).
OMX-029|logging|medium|CWE-778|T1562.002|mosquitto|Broker logging disabled|log_type none (or an equivalent) disables connection / subscription logs required for incident response.|Use log_type error warning notice information and send logs to syslog / a SIEM.
OMX-031|exposure|low|CWE-200|T1082|mosquitto|$SYS telemetry published with anonymous access|sys_interval > 0 (default 10s) publishes $SYS/# statistics while anonymous clients may connect.|Set sys_interval 0 or deny $SYS/# to untrusted clients.
OMX-032|auth|low|CWE-287|T1078|mosquitto|Zero-length client ids allowed|allow_zero_length_clientid true lets clients connect without an id; the broker assigns one, which defeats %c-based ACL isolation and auditing.|Set allow_zero_length_clientid false unless MQTT v5 assigned ids are required.
OMX-033|auth|info|CWE-306||mosquitto|No authentication method configured on listener|allow_anonymous is false but no password_file, plugin or PSK is configured — no client can log in. This is safe but probably a broken deployment.|Configure password_file or a plugin.
OMX-034|auth|pass|||all|Authentication and authorisation enforced|Anonymous access is disabled and an authentication + ACL mechanism is configured.|—
OMX-035|tls|pass|||all|All network listeners use TLS|Every non-loopback listener uses TLS.|—
OMX-040|auth|critical|CWE-306|T1078 / ICS T0859|emqx|EMQX authentication not configured — anonymous access|The authentication chain is empty / disabled (v5) or allow_anonymous = true (v4). EMQX then accepts every client without credentials.|Add an authenticator, e.g. authentication = [{mechanism = password_based, backend = built_in_database, password_hash_algorithm {name = pbkdf2, mac_fun = sha256, iterations = 4096}}].
OMX-041|acl|high|CWE-276|T1565 / ICS T0855|emqx|EMQX authorization no_match = allow|When no ACL source matches, EMQX allows the publish / subscribe (the v5 default is allow; v4 acl_nomatch = allow). Any client may write any topic not explicitly denied.|Set authorization { no_match = deny, deny_action = disconnect } and grant explicitly.
OMX-042|dashboard|critical|CWE-1392|T1078.001 / ICS T0812|emqx|EMQX dashboard default credentials (admin / public)|dashboard.default_password is "public" (or unset, which means "public"). The dashboard / REST API gives full control: create users, ACLs, rule-engine actions that can execute webhooks.|Set a strong dashboard.default_password before first start and change the admin password; restrict 18083 to the management network.
OMX-043|secrets|high|CWE-1392|T1210|all|Default Erlang distribution cookie|node.cookie / distributed_cookie is the shipped default (emqxsecretcookie, vmq) or missing. Anyone who reaches the Erlang distribution port (4369 + dynamic) can attach a remote shell and execute code as the broker user.|Set a long random cookie, firewall epmd / distribution ports and enable distribution TLS.
OMX-044|tls|high|CWE-319|T1040 / ICS T0842|all|No TLS MQTT listener enabled|Only plain TCP listeners are enabled — credentials and payloads are sent in clear text.|Enable the ssl / tls listener (8883) with server certificates and disable or loopback-bind 1883.
OMX-045|acl|medium|CWE-276|T1565|emqx|EMQX file ACL ends with {allow, all}|The file authorization source (acl.conf) contains `{allow, all}.` — the shipped catch-all that permits everything not denied above it.|Replace with explicit allow rules and finish with `{deny, all}.`.
OMX-046|dashboard|medium|CWE-319|T1133 / ICS T0883|emqx|Management dashboard over HTTP on all interfaces|The dashboard / REST API listener is plain HTTP and bound to 0.0.0.0, exposing admin credentials and API keys on the network.|Enable the https listener with a certificate, bind http to 127.0.0.1 and firewall the port.
OMX-047|secrets|medium|CWE-256|T1552|emqx|Passwords stored without hashing (plain algorithm)|password_hash_algorithm name = plain stores client passwords in clear text in the database.|Use pbkdf2 / bcrypt.
OMX-048|tls|medium|CWE-319|T1040|all|Plain WebSocket listener enabled|An unencrypted ws listener is enabled (8083 by default) next to or instead of wss.|Disable ws or bind it to loopback behind a TLS proxy; use wss (8084).
OMX-049|acl|low|CWE-778|T1562|emqx|Authorization deny_action = ignore|Clients violating ACLs stay connected and can keep probing topics silently.|Set deny_action = disconnect.
OMX-050|tls|medium|CWE-295|T1557|all|TLS listener without client certificate verification|ssl_options.verify = verify_none (or fail_if_no_peer_cert = false): no mutual TLS.|Use verify = verify_peer and fail_if_no_peer_cert = true for device fleets.
OMX-051|logging|low|CWE-532|T1005|all|Debug / trace logging enabled|Debug or trace logging can write credentials, tokens and full message payloads to disk.|Use warning / notice level in production.
OMX-052|parser|info|||all|Configuration parsed|Summary of the parsed configuration.|—
OMX-060|auth|critical|CWE-306|T1078 / ICS T0859|hivemq|HiveMQ allow-all extension active|hivemq-allow-all-extension (shipped and enabled in HiveMQ CE) authorises every client for every topic. HiveMQ logs a warning but runs wide open.|Install an authentication / authorisation extension (e.g. hivemq-file-rbac-extension) and create a DISABLED file in extensions/hivemq-allow-all-extension (or remove it).
OMX-061|tls|high|CWE-319|T1040 / ICS T0842|hivemq|HiveMQ listener without TLS|A tcp-listener / websocket-listener is bound to a non-loopback address without TLS.|Use tls-tcp-listener / tls-websocket-listener with a keystore; bind plain listeners to 127.0.0.1.
OMX-062|tls|medium|CWE-295|T1557|hivemq|HiveMQ TLS client authentication mode NONE|client-authentication-mode NONE (default) — the TLS listener does not authenticate devices.|Use REQUIRED with a truststore for device fleets (OPTIONAL at minimum).
OMX-063|parser|high|CWE-611|T1190|hivemq|XML DTD / entity declarations refused|config.xml contains a DOCTYPE / ENTITY declaration. OMqttX refuses to expand entities (XXE / billion-laughs safe); a broker config should never need them.|Remove the DOCTYPE / ENTITY definitions.
OMX-066|auth|medium|CWE-1188|T1078|hivemq|HiveMQ extension directory not found — default allow-all assumed|The extensions folder next to the configuration could not be inspected. A stock HiveMQ CE install enables hivemq-allow-all-extension.|Verify the extensions folder of the deployment.
OMX-070|auth|critical|CWE-306|T1078 / ICS T0859|vernemq|VerneMQ allow_anonymous = on|VerneMQ accepts clients without credentials.|Set allow_anonymous = off and enable vmq_passwd / vmq_diversity.
OMX-071|acl|high|CWE-862|T1565 / ICS T0855|vernemq|VerneMQ ACL plugin disabled|plugins.vmq_acl = off and no other authorisation plugin is enabled — every client can read and write every topic.|Set plugins.vmq_acl = on with vmq_acl.acl_file.
OMX-072|dashboard|medium|CWE-200|T1046 / ICS T0888|all|Status / metrics / HTTP API listener exposed|The HTTP listener (status page, Prometheus metrics, management API — default 8888 / 8222) is bound to all interfaces.|Bind the HTTP / monitoring listener to 127.0.0.1 or a management VLAN and protect it with auth.
OMX-073|auth|medium|CWE-295|T1557|vernemq|Listener does not require client certificates|listener.ssl.require_certificate = off — the TLS listener does not authenticate devices.|Set listener.ssl.require_certificate = on with a cafile.
OMX-074|bridge|low|CWE-362|T1565|vernemq|Publishing allowed during netsplit|allow_publish_during_netsplit / allow_register_during_netsplit trade consistency for availability, risking duplicated or lost commands in split-brain.|Leave them off for command / control topics.
OMX-090|auth|critical|CWE-306|T1078 / ICS T0859|nats|NATS server without any authorization|No authorization block, account users, operator / resolver or nkeys are configured — every client can publish / subscribe to every subject, including $SYS / $JS APIs.|Configure accounts with users / nkeys or an operator + resolver (JWT).
OMX-091|tls|high|CWE-319|T1040|nats|NATS client port without TLS|No tls {} block: client connections, tokens and payloads are cleartext.|Add tls { cert_file, key_file, ca_file, verify: true }.
OMX-092|dashboard|medium|CWE-200|T1046 / ICS T0888|nats|NATS monitoring endpoint exposed on all interfaces|http / http_port / monitor_port (8222) without a host serves /varz, /connz, /subsz — connection details, client IPs and subjects — to anyone on the network.|Use http: "127.0.0.1:8222" or https with a firewall.
OMX-093|limits|medium|CWE-770|T1499 / ICS T0814|nats|Accounts / JetStream without limits|Accounts or JetStream have no max connections / memory / storage limits; one tenant can exhaust the server.|Set account limits (or JWT limits) and jetstream { max_mem, max_file }.
OMX-094|secrets|high|CWE-256|T1552.001|all|Plaintext password / token in server configuration|A user password or authorization token is stored in clear text (not a bcrypt $2a$ hash).|Store bcrypt hashes (`nats server passwd`), nkeys or JWTs instead; restrict the config to 0640.
OMX-095|auth|medium|CWE-287|T1078|nats|no_auth_user maps anonymous clients to a real user|Clients that present no credentials are treated as the no_auth_user and inherit its permissions.|Remove no_auth_user or point it to a user with minimal permissions.
OMX-096|bridge|high|CWE-306|T1210|nats|Cluster / route port without authentication or TLS|The cluster {} block has neither authorization nor tls: any host reaching the route port can join the cluster and read every message.|Add cluster.authorization and cluster.tls with verify.
OMX-097|acl|high|CWE-269|T1565 / ICS T0855|nats|User may publish to every subject (>)|permissions.publish allows ">" — the user can publish anywhere, including service imports and JetStream API subjects.|List the allowed subjects explicitly.
OMX-098|logging|medium|CWE-532|T1005|nats|Trace logging enabled (payloads logged)|trace / trace_verbose writes full protocol messages — including CONNECT credentials and payloads — to the log.|Disable trace in production.
OMX-099|tls|medium|CWE-319|T1040|nats|WebSocket / leafnode TLS disabled|websocket.no_tls true or a leafnodes block without tls sends traffic in clear text.|Configure tls in the websocket / leafnodes blocks.
OMX-100|tls|low|CWE-295|T1557|nats|NATS TLS without client verification|tls.verify is not true — clients are not authenticated by certificate.|Set verify: true (or verify_and_map).
OMX-110|perms|high|CWE-732|T1546 / ICS T0889|all|Broker configuration file writable by other users|The configuration is group/world-writable: a local user can enable anonymous access or load a malicious plugin on next restart.|chown root:<broker> and chmod 0640.
OMX-111|perms|medium|CWE-732|T1552.001|all|Configuration with secrets readable by all users|The configuration contains credentials / cookies and is world-readable.|chmod 0640 and restrict the group.
OMX-112|perms|high|CWE-732|T1552.004|all|TLS private key readable by other users|The keyfile referenced by the broker is group/world-readable.|chmod 0600 / 0640 the private key.
OMX-113|tls|medium|CWE-295||all|Referenced TLS / auxiliary file missing|A cafile / certfile / keyfile or similar path does not exist (inside --root if given).|Fix the path or deploy the material.
OMX-114|parser|medium|CWE-1286||all|Configuration could not be fully parsed|Syntax errors were found; some checks may be incomplete.|Validate the configuration with the broker.
OMX-115|parser|info|||all|File unreadable|The file could not be read.|—
OMX-116|parser|info|||all|Internal check error|A check raised an unexpected error.|—
OMX-117|auth|pass|||all|Broker authentication enforced|Anonymous access is disabled and an authentication mechanism is configured.|—
"""

def _load_rules(db: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for ln in db.strip().splitlines():
        rid, cat, sev, cwe, mitre, prod, title, why, fix = ln.split("|", 8)
        out[rid] = {"id": rid, "category": cat, "severity": sev, "title": title, "cwe": cwe,
                    "mitre": mitre, "description": why, "remediation": fix, "product": prod}
    return out

RULES: Dict[str, Dict[str, str]] = _load_rules(_RULE_DB)

def finding(rule_id: str, evidence: str = "", file: str = "", line: int = 0,
            severity: Optional[str] = None, title: Optional[str] = None) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }

def mask(secret: Any) -> str:
    """Mask a secret for display (never print it unless show_secrets)."""
    s = str(secret or "")
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "<empty>"
    return s[:1] + "*" * 6 + " (" + str(len(s)) + " chars)"

def truthy(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    s = str(v).strip().strip('"\'').lower()
    if s in ("true", "on", "yes", "1", "enable", "enabled"):
        return True
    if s in ("false", "off", "no", "0", "disable", "disabled"):
        return False
    return None
