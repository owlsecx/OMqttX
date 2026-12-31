from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .colour_design_system import C
from .colour_design_system import color
from .html_report import place
from .htmlkit import html_chip, html_page, html_table, html_tiles
from .__init__ import __author__
from .__init__ import __version__
from .__init__ import __website__
from .finding_model import SEVERITIES
from .finding_model import sev_at_least
from .finding_model import sev_label
from .ui_primitives import ok
from .ui_primitives import print_header
from .ui_primitives import section

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO REPORTS
# ═══════════════════════════════════════════════════════════════


def load_report(path: str) -> Dict[str, Any]:
    """Read a saved JSON report; raises ValueError / OSError."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    if (not isinstance(doc, dict) or doc.get("tool") != "OMqttX"
            or not isinstance(doc.get("reports"), list) or "overall" not in doc):
        raise ValueError(f"{path}: not a JSON report of OMqttX")
    return doc


def _index(rep: Dict[str, Any], findings: List[Dict[str, Any]], floor: str) -> Dict[Tuple, Dict[str, Any]]:
    """Findings by what they say; a line that only moved is the same finding."""
    def name(f: Dict[str, Any]) -> str:
        return f["file"] if rep.get("root") or not f["file"] else Path(f["file"]).name
    return {(f["rule"], name(f), str(f["evidence"])): f for f in findings
            if f["severity"] not in ("info", "pass") and sev_at_least(f["severity"], floor)}


def compare_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Findings that are new and findings that are gone."""
    # a report saved with --min-severity does not know the findings below it
    floor = max((rep.get("min_severity") or "info" for rep in (old, new)),
                key=lambda s: -SEVERITIES.index(s) if s in SEVERITIES else 0)
    flat  = lambda rep: [f for r in rep["reports"] for f in r["findings"]]
    a, b  = _index(old, flat(old), floor), _index(new, flat(new), floor)
    excused = _index(new, new.get("accepted") or [], floor)
    head  = lambda rep: {"generated": rep.get("generated", ""), "grade": rep["overall"]["grade"],
                         "score": rep["overall"]["score"], "targets": [r["target"] for r in rep["reports"]]}
    order = lambda f: (SEVERITIES.index(f["severity"]), f["rule"], f["file"], f["line"])
    return {"tool": "OMqttX", "version": __version__, "type": "comparison", "min_severity": floor,
            "old": head(old), "new": head(new),
            "added": sorted((f for k, f in b.items() if k not in a), key=order),
            "resolved": sorted((f for k, f in a.items() if k not in b and k not in excused), key=order)}


_PARTS = (("added", "New since the old report"), ("resolved", "Resolved"))


def _head_lines(diff: Dict[str, Any]) -> List[str]:
    return [f"{t}: {diff[k]['generated']}  grade {diff[k]['grade']} ({diff[k]['score']})  "
            + ", ".join(diff[k]["targets"][:4]) for t, k in (("Old", "old"), ("New", "new"))]


def render_diff(diff: Dict[str, Any]) -> None:
    print_header("OMqttX — comparison")
    for line in _head_lines(diff):
        print("  " + line)
    if not diff["added"] and not diff["resolved"]:
        print()
        ok("No differences.")
    for key, title in _PARTS:
        if diff[key]:
            section(f"{title} ({len(diff[key])})")
        for f in diff[key]:
            print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.CYAN) + "  " + f["title"])
            print(color(f"  │      {place(f)}  {f['evidence']}", C.DIM))
    print()


def _diff_txt(diff: Dict[str, Any]) -> str:
    lines = [f"OMqttX {__version__} — comparison"] + _head_lines(diff)
    for key, title in _PARTS:
        lines += ["", f"{title.upper()} ({len(diff[key])})", "-" * 70]
        for f in diff[key]:
            lines += [f"[{f['severity'].upper()}] {f['rule']}  {f['title']}", f"    {place(f)}  {f['evidence']}"]
    return "\n".join(lines) + "\n"


def _diff_md(diff: Dict[str, Any]) -> str:
    lines = ["# OMqttX comparison", ""] + [f"- {x}" for x in _head_lines(diff)]
    for key, title in _PARTS:
        lines += ["", f"## {title} ({len(diff[key])})", ""]
        lines += [f"- **[{f['severity'].upper()}] {f['rule']}** {f['title']} — `{place(f)}`" for f in diff[key]]
    return "\n".join(lines) + "\n"


def _diff_csv(diff: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["change", "rule", "severity", "title", "file", "line", "evidence"])
    for key, _ in _PARTS:
        for f in diff[key]:
            w.writerow([key] + [f[k] for k in ("rule", "severity", "title", "file", "line", "evidence")])
    return buf.getvalue()


def _diff_html(diff: Dict[str, Any]) -> str:
    body = html_tiles([
        ("Old grade", diff["old"]["grade"], f"{diff['old']['score']}/100"),
        ("New grade", diff["new"]["grade"], f"{diff['new']['score']}/100"),
        ("New findings", len(diff["added"]), ""), ("Resolved", len(diff["resolved"]), "")])
    for key, title in _PARTS:
        if diff[key]:
            body += f"<h2>{title}</h2>" + html_table(["Severity", "Rule", "Finding", "Where", "Evidence"], [
                [(html_chip(f["severity"], f["severity"]), "n"), f["rule"], f["title"], place(f),
                 (html.escape(str(f["evidence"])), "b")] for f in diff[key]])
    if not diff["added"] and not diff["resolved"]:
        body += "<h2>No differences</h2>"
    return html_page("OMqttX", __version__, f"{__author__} · {__website__}", "audit comparison",
                     [("Old", diff["old"]["generated"]), ("New", diff["new"]["generated"])], body)


DIFF_FORMATS = {"txt": _diff_txt, "md": _diff_md, "csv": _diff_csv, "html": _diff_html,
                "json": lambda diff: json.dumps(diff, indent=2, default=str) + "\n"}
