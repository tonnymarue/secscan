import html
from pathlib import Path
from secscan.models import ScanReport, Severity

SEVERITY_BADGE_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#ca8a04",
    Severity.LOW: "#0284c7",
    Severity.INFO: "#64748b",
}

def save_json_report(report: ScanReport, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(incident=2), encoding="utf-8")

def save_html_report(report: ScanReport, output_path: Path) -> None:
    rows = []
    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    sorted_findings = sorted(report.findings, key=lambda f: severity_order[f.severity])

    for f in sorted_findings:
        color = SEVERITY_BADGE_COLORS[f.severity]
        evidence_html = (
            f"<div class='evidence'><strong>Evidence:</strong> <code>{html.escape(f.evidence)}</code></div>"
            if f.evidence
            else ""
        )
        rows.append(
            f"""
            <tr>
                <td><span class="badge" style="background:{color}">{html.escape(f.severity.value)}</span></td>
                <td>{html.escape(f.check_name)}</td>
                <td>
                    <strong>{html.escape(f.title)}</strong>
                    <div class="desc">{html.escape(f.description)}</div>
                    {evidence_html}
                </td>
                <td>{html.escape(f.recommendation)}</td>
            </tr>
            """
        )

    table_body = "\n".join(rows) if rows else "<tr><td colspan='4'>No issues detected.</td></tr>"
    score_color = "#16a34a" if report.score >= 85 else "#ca8a04" if report.score >= 60 else "#dc2626"

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>SecScan Report - {html.escape(report.target)}</title>
    <style>
        body {{ font-family: system-ui, -apple-system, san-serif; background: #0f172a; color: #e2e8f0 margin: 0; padding: 2rem; }}
        .container {{max-width: 1100px; margin: 0 auto; }}
        .summary {{ background: #1e293b; border-radius: 10px; padding: 1.5rem; margin-bottom: 1.5rem; display: flex; justify-content: space-between; align-items: centre; }}
        .score {{ font-size: 2rem; font-weight: 700; color: {score_color}; }}
        table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
        th, td {{ padding: 0.9rem 1 rem; text-align: left; border-radius: 6px; font-size: 0.75rem; font-weight: 700; }}
        .badge {{ color: #fff; padding: 0.2rem 0.55rem; border-radius: 6px; font-size: 0.75rem; font-weight: 700; }}
        .desc {{ color: #94a3b8; font-size: 0.85rem; margin-top: 0.25rem; }}
        .evidence {{ color: #e2e8f0; background: #0f172a; border-left: 3px solid #38bdf8; font-size: 0.85rem; margin-top: 0.45rem; padding: 0.35rem 0.6rem; border-radius: 4px; display: inline-block; }}
        code {{ background: transparent; color: #7dd3fc; padding: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="summary">
            <div>
                <h1 style="margin:0 0 0.4rem 0;">SecScan Report</h1>
                <div><strong>Target:</strong> {html.escape(report.target)}</div>
                <div><strong>Duration:</strong> {report.duration_seconds}s &bull; <strong>Findings:</strong> {len(report.findings)}</div>
                <div><strong>Timestamp (UTC):</strong> {report.started_at.strftime("%Y-%m-%d %H:%M:%S")}</div>
            </div>
            <div class="score">{report.score}/100</div>
        </div>
        <table>
            <thead>
                <tr>
                    <th style="width:110px;">Severity</th>
                    <th style="width:150px;">Check</th>
                    <th>Finding</th>
                    <th>Recommendation</th>
                </tr>
            </thead>
            <tbody>
                {table_body}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
