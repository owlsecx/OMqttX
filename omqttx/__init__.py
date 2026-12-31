# OMqttX — Offline MQTT Broker Configuration Auditor
# Audits MQTT broker configuration off disk and read-only across
# Eclipse Mosquitto (mosquitto.conf), EMQX (emqx.conf 5.x HOCON),
# HiveMQ CE (config.xml, entities refused), VerneMQ (cuttlefish
# key=value) and NATS (nats-server.conf). Parses each format, models
# listeners, authentication, TLS, ACLs (with a topic-match simulator),
# password files (mosquitto_passwd / vmq-passwd) and bridges, and
# flags anonymous access, plaintext listeners, weak TLS, permissive
# ACLs and dangerous defaults — mapping findings to CWE and MITRE
# ATT&CK / ATT&CK for ICS with a score, an A–F grade, hardened
# templates and TXT / MD / JSON / CSV / SARIF export. Standard library
# only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
