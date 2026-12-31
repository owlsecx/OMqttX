from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import grp
import re

from .path_helpers import Ctx, check_config_perms, read_text
from .rule_catalogue import finding
from .topic_matching import filter_covers, valid_filter

# ═══════════════════════════════════════════════════════════════
# ACL ANALYSER & SIMULATOR  (Mosquitto / VerneMQ acl_file syntax)
# ═══════════════════════════════════════════════════════════════


ANON = None  # principal for the anonymous section
ALL = "*"    # principal for `pattern` rules

class AclEntry:
    __slots__ = ("kind", "access", "topic", "user", "line", "raw")

    def __init__(self, kind: str, access: str, topic: str, user: Optional[str], line: int, raw: str) -> None:
        self.kind, self.access, self.topic, self.user, self.line, self.raw = kind, access, topic, user, line, raw

    def principal(self) -> str:
        if self.kind == "pattern":
            return "all clients (pattern)"
        return "anonymous" if self.user is None else "user " + str(self.user)

_ACCESS = ("read", "write", "readwrite", "deny", "subscribe")

def parse_acl(text: str) -> Tuple[List[AclEntry], List[Tuple[int, str]]]:
    entries: List[AclEntry] = []
    errors: List[Tuple[int, str]] = []
    user: Optional[str] = ANON
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(None, 1)
        kw = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        if kw == "user":
            if not rest:
                errors.append((n, "user without name"))
                continue
            user = rest
            continue
        if kw in ("topic", "pattern"):
            sub = rest.split(None, 1)
            if not sub:
                errors.append((n, kw + " without topic"))
                continue
            if sub[0].lower() in _ACCESS:
                access = sub[0].lower()
                topic = sub[1].strip() if len(sub) > 1 else ""
            else:
                access, topic = "readwrite", rest
            if not topic:
                errors.append((n, kw + " " + access + " without topic"))
                continue
            check = re.sub(r"%[a-zA-Z]", "x", topic) if kw == "pattern" else topic
            if not valid_filter(check):
                errors.append((n, "invalid topic filter '" + topic + "'"))
                continue
            entries.append(AclEntry(kw, access, topic, user if kw == "topic" else ALL, n, ln))
            continue
        errors.append((n, "unknown keyword '" + parts[0] + "'"))
    return entries, errors

def _acc_set(access: str) -> Set[str]:
    return {"read": {"read"}, "subscribe": {"read"}, "write": {"write"},
            "readwrite": {"read", "write"}, "deny": set()}.get(access, set())

def _pattern_fill(topic: str, user: Optional[str], clientid: Optional[str]) -> Optional[str]:
    if "%u" in topic:
        if not user or "+" in user or "#" in user or "/" in user:
            return None
        topic = topic.replace("%u", user)
    if "%c" in topic:
        if not clientid or "+" in clientid or "#" in clientid or "/" in clientid:
            return None
        topic = topic.replace("%c", clientid)
    return topic

def normalize_action(a: str) -> str:
    a = a.strip().lower()
    if a in ("write", "publish", "pub", "w"):
        return "write"
    if a in ("read", "subscribe", "sub", "r"):
        return "read"
    raise ValueError("action must be read/subscribe or write/publish")

def simulate(entries: List[AclEntry], user: Optional[str], action: str, topic: str,
             clientid: Optional[str] = None) -> Dict[str, Any]:
    """Decide whether `user` may perform `action` on `topic` (Mosquitto 2.x semantics).

    Deny rules are evaluated first; then any matching allow grants access. With no match the
    request is denied (an ACL file is a default-deny allow-list)."""
    act = normalize_action(action)
    if user in ("", "-", "anonymous", "anon"):
        user = None
    cid = clientid if clientid is not None else user
    if not valid_filter(topic) and act == "read":
        return {"allowed": False, "reason": "invalid subscription filter", "line": 0}
    if act == "write" and ("+" in topic or "#" in topic):
        return {"allowed": False, "reason": "cannot publish to a wildcard topic", "line": 0}
    cands: List[Tuple[AclEntry, str]] = []
    for e in entries:
        if e.kind == "topic":
            if e.user != user:
                continue
            cands.append((e, e.topic))
        else:
            t = _pattern_fill(e.topic, user, cid)
            if t is None:
                continue
            cands.append((e, t))
    for e, t in cands:
        if e.access == "deny" and (filter_covers(t, topic) or (act == "read" and filter_covers(topic, t))):
            return {"allowed": False, "reason": "explicit deny (" + e.raw + ")", "line": e.line}
    for e, t in cands:
        if e.access == "deny":
            continue
        if act not in _acc_set(e.access):
            continue
        if act == "write" and e.access == "subscribe":
            continue
        if filter_covers(t, topic):
            return {"allowed": True, "reason": "granted by " + e.principal() + " rule (" + e.raw + ")",
                    "line": e.line}
    return {"allowed": False, "reason": "no matching grant (default deny)", "line": 0}

def _is_hash_grant(topic: str) -> bool:
    return topic in ("#", "+/#") or bool(re.fullmatch(r"(\+/)+#", topic))

def audit_acl_text(text: str, disp: str, anon_allowed: Optional[bool] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Semantic analysis of an ACL file."""
    ff: List[Dict[str, Any]] = []
    entries, errors = parse_acl(text)
    for n, e in errors:
        ff.append(finding("OMX-018", e, disp, n))
    users: Set[str] = {e.user for e in entries if e.kind == "topic" and e.user is not None}
    anon_entries = [e for e in entries if e.kind == "topic" and e.user is None]
    patterns = [e for e in entries if e.kind == "pattern"]
    # wildcard grants
    for e in entries:
        if e.access == "deny":
            continue
        acc = _acc_set(e.access)
        broad = _is_hash_grant(e.topic)
        if broad and "write" in acc:
            if e.kind == "pattern" or e.user is None:
                ff.append(finding("OMX-010", e.principal() + ": " + e.raw, disp, e.line))
            else:
                ff.append(finding("OMX-011", e.principal() + ": " + e.raw, disp, e.line))
        elif broad and "read" in acc:
            sev = "high" if (e.kind == "pattern" or e.user is None) else "medium"
            ff.append(finding("OMX-012", e.principal() + ": " + e.raw, disp, e.line, severity=sev))
        if e.topic.startswith("$SYS") and "read" in acc and (e.kind == "pattern" or e.user is None):
            ff.append(finding("OMX-015", e.principal() + ": " + e.raw, disp, e.line))
    # anonymous section
    if anon_entries:
        sev = "medium" if anon_allowed is not False else "low"
        ff.append(finding("OMX-017", str(len(anon_entries)) + " grant(s) before the first `user` line, e.g. '" +
                          anon_entries[0].raw + "'", disp, anon_entries[0].line, severity=sev))
    # pattern semantics
    for e in patterns:
        toks = re.findall(r"%[A-Za-z]", e.topic)
        if not toks:
            if e.access != "deny" and not e.topic.startswith("$SYS"):
                sev = "high" if "write" in _acc_set(e.access) else "medium"
                if not _is_hash_grant(e.topic):
                    ff.append(finding("OMX-013", e.raw, disp, e.line, severity=sev))
            continue
        problems = []
        bad = [t for t in toks if t not in ("%u", "%c")]
        if bad:
            problems.append("unknown token " + ",".join(sorted(set(bad))))
        levels = e.topic.split("/")
        first_sub = min(i for i, l in enumerate(levels) if re.search(r"%[uc]", l)) if re.search(r"%[uc]", e.topic) else -1
        for l in levels:
            if re.search(r"%[uc]", l) and l not in ("%u", "%c"):
                problems.append("partial-level substitution '" + l + "'")
        if first_sub > 0 and any(l in ("+", "#") for l in levels[:first_sub]):
            problems.append("wildcard before the substitution level")
        if problems and e.access != "deny":
            ff.append(finding("OMX-014", e.raw + " — " + "; ".join(problems), disp, e.line))
    # overlapping / redundant grants
    groups: Dict[str, List[AclEntry]] = {}
    for e in entries:
        if e.access == "deny":
            continue
        key = ("pattern" if e.kind == "pattern" else ("anon" if e.user is None else "u:" + str(e.user)))
        groups.setdefault(key, []).append(e)
    reported: Set[int] = set()
    for key, grp in groups.items():
        for a in grp:
            for b in grp:
                if a is b or a.line in reported:
                    continue
                if _acc_set(a.access) <= _acc_set(b.access) and filter_covers(b.topic, a.topic) \
                        and (a.topic != b.topic or a.line > b.line):
                    ff.append(finding("OMX-016", "line " + str(a.line) + " '" + a.raw + "' is covered by line " +
                                      str(b.line) + " '" + b.raw + "'", disp, a.line))
                    reported.add(a.line)
                    break
    stats = {"entries": len(entries), "users": len(users), "patterns": len(patterns),
             "anonymous_rules": len(anon_entries), "errors": len(errors)}
    return ff, stats

def audit_acl_file(ctx: Ctx, path: str, base: Path, cfg_disp: str, line: int,
                   anon_allowed: Optional[bool]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    rp = ctx.real(path, base)
    if not path_is_file(rp):
        return [finding("OMX-009", "acl_file " + path + " not found", cfg_disp, line)], {}
    disp = ctx.display(rp)
    try:
        text = read_text(rp)
    except OSError as e:
        return [finding("OMX-115", str(e), disp)], {}
    ff, stats = audit_acl_text(text, disp, anon_allowed)
    ff.extend(check_config_perms(rp, disp, False))
    return ff, stats
