import asyncio
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from secscan.checks.cors import CORSCheck
from secscan.checks.headers import SecurityHeadersCheck
from secscan.engine import ScanEngine
from secscan.models import ScanReport, Severity
from secscan.checks.paths import ExposedPathsCheck
from secscan.checks.ssl_tls import SSLTLSCheck
from secscan.report import save_html_report, save_json_report

app = typer.Typer(help="Async Web & API Security Configuration Scanner")
console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

def _score_color(score: int) -> str:
    if score >= 85:
        return "green"
    if score >= 60:
        return "yellow"
    return "red"

def _render_report(report: ScanReport) -> None:
    color = _score_color(report.score)
    summary = (
        f"[bold]Target:[/bold] {report.target}\n"
        f"[bold]Duration:[/bold] {report.duration_seconds}s\n"
        f"[bold]Findings:[/bold] {len(report.findings)}\n"
        f"[bold]Security Score:[/bold] [{color}]{report.score}/100[/{color}]"
    )
    console.print(Panel(summary, title="SecScan Summary", expand=False))

    if not report.findings:
        console.print("[green]No issues detected by the enabled checks.[/green]")
        return


    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    sorted_findings = sorted(
        report.findings, key=lambda f: severity_order[f.severity]
    )

    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("Severity", width=10)
    table.add_column("Check", width=18)
    table.add_column("Title", width=28)
    table.add_column("Recommendation")

    for finding in sorted_findings:
        sev_style = SEVERITY_COLORS[finding.severity]
        table.add_row(
            f"[{sev_style}]{finding.severity.value}[/{sev_style}]",
            finding.check_name,
            finding.title,
            finding.recommendation,
        )

    console.print(table)

@app.command()
def scan(
    target_url: str = typer.Argument(..., help="Target URL (e.g., https://example.com)"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", min=1, max=20),
    timeout: float = typer.Option(10.0, "--timeout", "-t", min=1.0),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Optional path to save the report as JSON."
    ),
) -> None:
    if not target_url.startswith(("http://", "https://")):
        console.print("[red]Error:[/red] target_url must start with http:// or https://")
        raise typer.Exit(code=1)

    checks = [
        SecurityHeadersCheck(),
        SSLTLSCheck(),
        CORSCheck(),
        ExposedPathsCheck(),
    ]
    engine = ScanEngine(
        checks=checks,
        max_concurrency=concurrency,
        timeout=timeout,
    )

    with console.status(f"[bold cyan]Scanning {target_url}...[/bold cyan]"):
        report = asyncio.run(engine.scan(target_url))

    _render_report(report)

    if output:
        if output.suffix.lower() == ".html":
            save_html_report(report, output)
            console.print(f"\n[green]Saved HTML report to:[/green] {output}")
        else:
            save_json_report(report, output)
            console.print(f"\n[green]Saved JSON report to:[/green] {output}")

if __name__ == "__main__":
    app()