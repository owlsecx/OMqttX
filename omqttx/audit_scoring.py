from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .colour_design_system import C
from .emqx import audit_emqx
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .hivemq import audit_hivemq
from .mosquitto_auditor import audit_mosquitto
from .nats import audit_nats
from .path_helpers import Ctx
from .rule_catalogue import finding
from .standalone_acl import audit_acl_standalone
from .ui_primitives import stamp
from .vernemq import audit_vernemq

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


_AUDITORS: Dict[str, Any] = {
    "mosquitto": audit_mosquitto, "acl": audit_acl_standalone, "emqx": audit_emqx,
    "hivemq": audit_hivemq, "vernemq": audit_vernemq, "nats": audit_nats,
}

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))

def audit_file(kind: str, path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    disp = ctx.display(path)
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    try:
        res = _AUDITORS[kind](ctx, path)
        ff.extend(res["findings"])
        summary = res.get("summary", {})
    except OSError as e:
        ff.append(finding("OMX-115", str(e), disp))
    except Exception as e:  # never let one target kill the run
        ff.append(finding("OMX-116", type(e).__name__ + ": " + str(e), disp))
    ff.append(finding("OMX-052", PRODUCTS.get(kind, kind) + " — " +
                      ", ".join(str(k) + "=" + str(v) for k, v in summary.items() if k != "role")[:160],
                      disp))
    ff = sort_findings(dedupe(ff))
    return {"target": disp, "path": str(path), "kind": kind,
            "role": summary.get("role", PRODUCTS.get(kind, kind)), "summary": summary, "findings": ff,
            "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
            "timestamp": stamp(utc=True) + "Z"}

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for kind in ("mosquitto", "acl", "emqx", "hivemq", "vernemq", "nats"):
        for p in targets.get(kind, []):
            reports.append(audit_file(kind, p, ctx))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OMqttX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
