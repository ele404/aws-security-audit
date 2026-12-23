"""
report.py - Costruzione e scrittura del report (terminale, JSON, HTML).
"""

import html
import json

from .findings import (
    SEVERITIES, count_by_severity, filter_findings, risk_rating, risk_score,
    score_by_resource, sort_findings,
)

CSS = """
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }
h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 1.5rem; }
table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
th, td { border: 1px solid #ccc; padding: 6px 10px; text-align: left; vertical-align: top; font-size: 0.9rem; }
th { background: #f0f0f0; }
.sev { font-weight: bold; white-space: nowrap; }
.critical { color: #fff; background: #8b0000; } .high { color: #fff; background: #d9534f; }
.medium { background: #f0ad4e; } .low { background: #d9edf7; } .info { background: #eee; }
.meta { color: #555; font-size: 0.9rem; } .score { font-size: 1.1rem; margin: 1rem 0; }
"""


def build_report(identity, services, findings, errors, stats, started, finished, min_severity="INFO", regions=None):
    ordered = sort_findings(findings)
    shown = filter_findings(ordered, min_severity)
    score = risk_score(findings)
    return {
        "tool": "aws-security-audit",
        "account": identity.get("Account", "unknown"),
        "caller_arn": identity.get("Arn", "unknown"),
        "services": services,
        # con che scope: due report si confrontano solo se e' lo stesso
        "regions": regions or [],
        "min_severity": min_severity,
        "started_utc": started.isoformat(),
        "finished_utc": finished.isoformat(),
        "checked": stats,
        "risk_score": score,
        "risk_rating": risk_rating(score),
        "top_resources": [{"resource": name, "score": points}
                          for name, points in score_by_resource(findings)[:5]],
        "summary": count_by_severity(shown),
        "findings": [f.to_dict() for f in shown],
        "errors": errors,
    }


def term_safe(text, keep_newlines=False):
    """
    Testo arrivato dal bersaglio, reso innocuo per il terminale e per i file di testo.
    I caratteri di controllo diventano visibili (ESC -> \\x1b): una sequenza ANSI in un
    banner potrebbe cancellare lo schermo, cambiare il titolo della finestra o nascondere
    righe dell'output, e un "a capo" potrebbe falsificare una riga.
    """
    out = []
    for ch in str(text):
        if ch.isprintable() or (keep_newlines and ch in "\n\t"):
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def print_summary(report):
    checked = report["checked"]
    parts = [f"{checked.get(k, 0)} {k}" for k in
             ("buckets", "security_groups", "users", "policies", "log_files") if k in checked]
    if parts:
        print("Checked: " + ", ".join(parts) + "\n")

    if not report["findings"]:
        print("No findings.")
    for item in report["findings"]:
        where = item["service"]
        if item["region"] != "global":
            where += "/" + item["region"]
        print(f"[{item['severity']:<8}] {term_safe(where):<16} {term_safe(item['resource'])}")
        print(f"             {term_safe(item['title'])}: {term_safe(item['detail'])}")

    counts = report["summary"]
    print("\nSummary: " + ", ".join(f"{name} {counts[name]}" for name in reversed(SEVERITIES)))
    print(f"Risk score: {report['risk_score']}/100 ({report['risk_rating']})")
    if report["errors"]:
        print("Note: some checks failed (listed below), so this score may be too low.")
    if report["top_resources"]:
        print("\nHighest-risk resources:")
        for entry in report["top_resources"]:
            print(f"  {entry['score']:>3}  {term_safe(entry['resource'])}")
    if report["errors"]:
        print(f"\n{len(report['errors'])} check(s) could not be completed:")
        for error in report["errors"]:
            print(f"  - {term_safe(error)}")


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)


def write_html(report, path):
    """Nomi di bucket, utenti, policy e CloudTrail non sono fidati: tutto passa da html.escape()."""
    esc = html.escape
    counts = report["summary"]
    summary = ", ".join(f"{esc(name)}: {counts[name]}" for name in reversed(SEVERITIES))
    score_note = ""
    if report["errors"]:
        score_note = " Some checks failed (see the end of the page), so this score may be too low."

    rows = []
    for item in report["findings"]:
        severity = esc(item["severity"])
        rows.append("<tr>"
                    f'<td class="sev {severity.lower()}">{severity}</td>'
                    f"<td>{esc(item['service'])}</td><td>{esc(item['region'])}</td>"
                    f"<td>{esc(item['resource'])}</td><td>{esc(item['title'])}</td>"
                    f"<td>{esc(item['detail'])}</td><td>{esc(item['remediation'])}</td></tr>")
    if not rows:
        rows.append('<tr><td colspan="7">No findings.</td></tr>')

    top = ""
    if report["top_resources"]:
        items = "".join(f"<li>{e['score']} - {esc(e['resource'])}</li>" for e in report["top_resources"])
        top = f"<h2>Highest-risk resources</h2><ul>{items}</ul>"
    error_block = ""
    if report["errors"]:
        items = "".join(f"<li>{esc(e)}</li>" for e in report["errors"])
        error_block = f"<h2>Checks that could not be completed</h2><ul>{items}</ul>"

    page = ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            "<title>AWS security audit</title>\n"
            f"<style>{CSS}</style>\n</head>\n<body>\n<h1>AWS security audit</h1>\n"
            f'<p class="meta">Account {esc(str(report["account"]))} | {esc(report["started_utc"])} | {summary}</p>\n'
            f'<p class="score">Risk score: <strong>{report["risk_score"]}/100</strong> '
            f'({esc(report["risk_rating"])}).{score_note}</p>\n'
            "<table>\n<tr><th>Severity</th><th>Service</th><th>Region</th><th>Resource</th>"
            "<th>Issue</th><th>Detail</th><th>Remediation</th></tr>\n"
            + "\n".join(rows) + f"\n</table>\n{top}\n{error_block}\n</body>\n</html>\n")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(page)
