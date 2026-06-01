import json
import os
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich import box
from rich.panel import Panel

from src.models import MerchantRiskReport

console = Console()

_SEVERITY_COLOR = {
    "Critical": "bold red",
    "High": "red",
    "Medium": "yellow",
    "Low": "cyan"
}

_RATING_COLOR = {
    "CRITICAL RISK": "bold red",
    "HIGH RISK": "red",
    "MEDIUM RISK": "yellow",
    "LOW RISK": "green"
}


def print_report(report: MerchantRiskReport) -> None:
    rc = _RATING_COLOR.get(report.overall_rating, "white")
    header = (
        f"[bold]{report.url}[/bold]\n"
        f"Domain : {report.domain}\n"
        f"Title  : {report.page_title or '(none)'}\n\n"
        f"Overall Risk : [{rc}]{report.overall_rating}[/{rc}]"
        f"  (score {report.overall_score})\n"
        f"[dim]{report.summary}[/dim]"
    )
    console.print(Panel(
        header,
        title="[bold blue]Merchant Risk Assessment[/bold blue]",
        border_style="blue"
    ))

    if not report.findings:
        console.print("[green]No risk findings.[/green]\n")
        return

    tbl = Table(
        title=f"Findings ({len(report.findings)})",
        box=box.ROUNDED,
        show_lines=True,
        expand=True
    )
    tbl.add_column("#",         style="dim",  width=3)
    tbl.add_column("Severity",  style="bold", width=10)
    tbl.add_column("Category",               width=25)
    tbl.add_column("Rule",      style="dim",  width=25)
    tbl.add_column("Element",                width=30)
    tbl.add_column("Evidence & Rationale",   min_width=30)

    for i, f in enumerate(report.findings, 1):
        sc = _SEVERITY_COLOR.get(f.severity, "white")
        tbl.add_row(
            str(i),
            f"[{sc}]{f.severity}[/{sc}]",
            f.risk_category,
            f.rule_triggered,
            f.detected_element[:50],
            f"{f.matched_evidence}\n[dim]{f.rationale[:120]}[/dim]",
        )
    console.print(tbl)
    console.print()


def save_json(reports: list[MerchantRiskReport], output_dir: str = "results") -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    ts    = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    fname = os.path.join(output_dir, f"risk_report_{ts}.json")
    with open(fname, "w", encoding="utf-8") as fh:
        json.dump([r.to_dict() for r in reports], fh, indent=2, ensure_ascii=False)
    return fname