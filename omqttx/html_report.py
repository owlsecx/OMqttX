from __future__ import annotations

import html
from typing import Any, Dict

from .finding_model import SEVERITIES
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .__init__ import __author__
from .__init__ import __version__
from .__init__ import __website__

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════


def place(f: Dict[str, Any]) -> str:
    return f["file"] + (":" + str(f["line"]) if f["line"] else "")


def _finding(f: Dict[str, Any]) -> str:
    e = html.escape
    refs = " · ".join(x for x in (f["cwe"], ("MITRE ATT&CK " + f["mitre"]) if f["mitre"] else "") if x)
    return (f'<details class="find"><summary>{html_chip(f["severity"], f["severity"])} {e(f["rule"])} '
            f'{e(f["title"])} — {e(place(f))}</summary>'
            + (f'<p><b>Evidence:</b> <code>{e(str(f["evidence"]))}</code></p>' if f["evidence"] else "")
            + (f'<p>{e(f["detail"])}</p>' if f.get("detail") else "")
            + (f'<p><b>Fix:</b> {e(f["fix"])}</p>' if f["fix"] and f["fix"] != "—" else "")
            + (f"<p>{e(refs)}</p>" if refs else "") + "</details>\n")


def report_to_html(result: Dict[str, Any]) -> str:
    total, reports = result["overall"], result["reports"]
    body = html_tiles([("Grade", total["grade"], f"score {total['score']}/100")]
                      + [(s.capitalize(), total["counts"].get(s, 0), "findings") for s in SEVERITIES[:5]])
    if len(reports) > 1:
        body += "<h2>Audited</h2>" + html_table(["Target", "Role", "Grade", "Score", "Critical", "High", "Medium"], [
            [(html.escape(r["target"]), "n"), str(r.get("role") or "–"), r["score"]["grade"], r["score"]["score"]]
            + [r["score"]["counts"].get(s, 0) for s in SEVERITIES[:3]] for r in reports])
    if any(r["findings"] for r in reports):
        body += html_search("Filter by rule, file, text…")
    for r in reports:
        body += (f"<h2>{html.escape(r['target'])} — grade {html.escape(r['score']['grade'])}, "
                 f"{r['score']['score']}/100</h2>")
        rows = [[k, str(v)] for k, v in (r.get("summary") or {}).items() if k != "role"]
        if rows:
            body += ("<details><summary>Effective configuration</summary>"
                     + html_table(["Setting", "Value"], rows) + "</details>\n")
        body += "".join(_finding(f) for f in r["findings"]) or "<p>No findings.</p>"
    if result.get("accepted"):
        body += "<h2>Accepted, not counted</h2>" + html_table(
            ["Severity", "Rule", "Finding", "Where", "Reason", "Until"],
            [[(html_chip(f["severity"], f["severity"]), "n"), f["rule"], f["title"], place(f), f["reason"],
              f["expires"] or "–"] for f in result["accepted"]])
    return html_page("OMqttX", __version__, f"{__author__} · {__website__}", "configuration audit",
                     [("Generated", result["generated"])] + ([("Root", result["root"])] if result.get("root") else []),
                     body, "; ".join(result.get("notes") or []))
