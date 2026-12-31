<h1 align="center">🦉 OMqttX</h1>

<p align="center"><b>Offline MQTT Broker Configuration Auditor</b><br/>
Mosquitto · EMQX · HiveMQ CE · VerneMQ · NATS · listeners · auth · TLS · ACLs · topic simulator</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OMqttX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING USE ONLY.** Audit only brokers you own or are
> explicitly permitted to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OMqttX audits MQTT broker configuration from disk, strictly read-only, across the
major brokers: Eclipse Mosquitto (`mosquitto.conf`), EMQX (`emqx.conf`, 5.x
HOCON), HiveMQ CE (`config.xml`, entities refused), VerneMQ (cuttlefish
`key = value`) and NATS (`nats-server.conf`). It parses each format, models
listeners, authentication, TLS and ACLs, understands MQTT topic matching
(`+` / `#` / `$SYS`) with a built-in ACL simulator, and reads password files
(`mosquitto_passwd` / `vmq-passwd`). It flags anonymous access, plaintext
listeners, weak TLS, permissive ACLs and dangerous defaults, mapping each finding
to a CWE and a MITRE ATT&CK (incl. ATT&CK for ICS) technique, scoring an A–F
grade, with hardened templates and HTML / TXT / MD / JSON / CSV / SARIF export.

## 💭 Why I built this

MQTT runs a lot of IoT and OT, and brokers ship wide open — `allow_anonymous
true`, a `1883` plaintext listener on `0.0.0.0`, an ACL with `topic readwrite #`.
Each broker has its own config dialect, so I wanted one tool that speaks all of
them, actually simulates whether a given user can publish/subscribe to a topic,
and turns it into a benchmarked report with the hardened config to fix it — all
offline.

## ✨ Features

- **Five brokers** — Mosquitto, EMQX (HOCON), HiveMQ CE (XML), VerneMQ, NATS
- **Listeners / auth / TLS** modelling per broker
- **ACL analyser & simulator** — MQTT topic matching (`+`, `#`, `$SYS`),
  publish/subscribe decision for a user + topic (`--simulate`)
- **Password files** — `mosquitto_passwd` / `vmq-passwd` hash strength
- Flags anonymous access, plaintext listeners, weak TLS, permissive ACLs
- **Framework mapping** — CWE + MITRE ATT&CK / ATT&CK for ICS, A–F grade
- `--root`-aware discovery, auto broker detection
- **Exports** — HTML / TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** per broker (`--template`), rule catalogue
- **Self-test** (`--demo`) with insecure fixtures
- Interactive menu-driven TUI and a full non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any MQTT / NATS broker setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OMqttX.git
cd OMqttX
pip install .          # installs the `OMqttX` command
# or: python3 -m omqttx
```

## 🚀 Usage

```bash
OMqttX                                           # interactive menu
OMqttX --demo                                    # insecure fixtures
OMqttX /etc/mosquitto/mosquitto.conf             # auto-detect & audit
OMqttX --emqx /etc/emqx/emqx.conf                # audit a specific broker
OMqttX --acl acl_file --simulate 'user:topic/x:read'   # ACL decision
OMqttX --root ./rootfs --scan --format sarif -o out.sarif --fail-on high
OMqttX --template mosquitto | --explain OMX-001 | --list-rules | --version
OMqttX --root ./image -o report.html                  # the file name decides the format
OMqttX --root ./image --accept accepted.json          # known exceptions, see below
OMqttX --root ./image --baseline old.json             # new and resolved findings
OMqttX --compare old.json new.json -o diff.html       # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a MQTT / NATS broker configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OMX-028", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`omqttx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`path_helpers`, `topic_matching`, `password_file`, `acl_analyser`,
`mosquitto_parser`, `mosquitto_auditor`, `hocon_parser`, `emqx`, `hivemq`,
`vernemq`, `nats`, `standalone_acl`, `discovery`, `audit_scoring`, `rendering`,
`exports`, `save_clipboard`, `batch_module`, `hardened_templates`,
`acl_simulator`, `demo_selftest`, `interactive_modules`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OMqttX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
