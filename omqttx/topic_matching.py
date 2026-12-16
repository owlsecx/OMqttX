from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# MQTT TOPIC MATCHING
# ═══════════════════════════════════════════════════════════════


def valid_filter(f: str) -> bool:
    if f == "":
        return False
    lv = f.split("/")
    for i, l in enumerate(lv):
        if "#" in l and (l != "#" or i != len(lv) - 1):
            return False
        if "+" in l and l != "+":
            return False
    return True

def filter_covers(acl: str, req: str) -> bool:
    """True if every topic matched by `req` (a topic or filter) is matched by ACL filter `acl`."""
    a, r = acl.split("/"), req.split("/")
    if req.startswith("$") and (a[0] in ("+", "#")):
        return False
    i = 0
    while i < len(a):
        if a[i] == "#":
            return True
        if i >= len(r):
            # 'a/#' also matches 'a'
            return i == len(a) - 1 and a[i] == "#"
        if a[i] == "+":
            if r[i] == "#":
                return False
        elif a[i] != r[i]:
            return False
        i += 1
    return len(r) == len(a)
