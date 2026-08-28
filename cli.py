#!/usr/bin/env python3
"""
Tri-Netra OSINT — Advanced CLI Interface
"""

import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.syntax import Syntax

from core.database import init_db, get_session, Investigation, Finding, Entity, Case
from core.engine import engine
from core.reporter import generate_json, generate_csv, generate_html
from modules import ALL_MODULES

console = Console()

# ============================================================================
# Root group
# ============================================================================

@click.group()
def cli():
    """👁️  Tri-Netra OSINT — Advanced Terminal Interface"""
    pass


# ============================================================================
# init-db
# ============================================================================

@cli.command("init-db")
def init_database():
    """Initialize (or re-create) the SQLite database schema."""
    with console.status("[bold blue]Initializing database...[/bold blue]"):
        try:
            init_db()
            console.print("[bold green]✔[/bold green] Database initialized successfully.")
        except Exception as e:
            console.print(f"[bold red]✘ Database initialization failed:[/bold red] {e}")
            sys.exit(1)


# ============================================================================
# investigate  (sub-group)
# ============================================================================

@cli.group("investigate")
def investigate_group():
    """Manage OSINT investigations."""
    init_db()


@investigate_group.command("start")
@click.argument("target")
@click.option("--modules", "-m", multiple=True, help="Module IDs to run (default: all compatible).")
@click.option("--tags", "-g", multiple=True, help="Tags to attach to the investigation.")
@click.option("--case-id", "-c", default=None, help="Attach investigation to a case UUID.")
@click.option("--wait", "-w", is_flag=True, default=False, help="Block and stream progress until investigation finishes.")
@click.option("--report", "-r", type=click.Choice(["json", "csv", "html"]), default=None, help="Auto-generate report after completion (requires --wait).")
@click.option("--output", "-o", default=None, help="Output file path for the report.")
def investigate_start(target, modules, tags, case_id, wait, report, output):
    """Start an OSINT investigation against TARGET.

    \b
    Examples:
      tri-netra investigate start john@example.com
      tri-netra investigate start github.com --wait --report html -o report.html
      tri-netra investigate start 8.8.8.8 -m whois_ip -m threat_intel --wait
    """
    console.print(Panel(
        f"[bold cyan]Target:[/bold cyan] [yellow]{target}[/yellow]",
        title="[bold]👁️  Tri-Netra — Launching Investigation[/bold]",
        border_style="cyan"
    ))

    selected = list(modules) if modules else None
    tag_list = list(tags) if tags else []

    inv_id = engine.start_investigation(
        target=target,
        case_id=case_id,
        selected_modules=selected,
        tags=tag_list
    )

    console.print(f"[green][+] Investigation started![/green] ID: [bold cyan]{inv_id}[/bold cyan]")

    if wait:
        _poll_and_display(inv_id)

        if report:
            _export_report(inv_id, report, output, target)
    else:
        console.print(
            f"\n[dim]Track progress:[/dim] [cyan]tri-netra investigate status {inv_id}[/cyan]"
        )


@investigate_group.command("status")
@click.argument("investigation_id")
def investigate_status(investigation_id):
    """Show current status of an investigation."""
    init_db()
    db = get_session()
    try:
        inv = db.query(Investigation).filter_by(id=investigation_id).first()
        if not inv:
            console.print(f"[red]✘ Investigation not found:[/red] {investigation_id}")
            sys.exit(1)

        finding_count = db.query(Finding).filter_by(investigation_id=investigation_id).count()
        entity_count = db.query(Entity).filter_by(investigation_id=investigation_id).count()

        status_color = {
            "completed": "green", "failed": "red",
            "running": "yellow", "pending": "blue"
        }.get(inv.status, "white")

        console.print(Panel(
            f"[bold cyan]Target:[/bold cyan]    {inv.seed_value}\n"
            f"[bold cyan]Type:[/bold cyan]      {inv.input_type}\n"
            f"[bold cyan]Status:[/bold cyan]    [{status_color}]{inv.status.upper()}[/{status_color}]  ({inv.progress}%)\n"
            f"[bold cyan]Risk Score:[/bold cyan] [bold red]{inv.risk_score}/100[/bold red]\n"
            f"[bold cyan]Findings:[/bold cyan]  {finding_count}\n"
            f"[bold cyan]Entities:[/bold cyan]  {entity_count}\n"
            f"[bold cyan]Started:[/bold cyan]   {inv.start_time}\n"
            f"[bold cyan]Completed:[/bold cyan] {inv.end_time or '—'}",
            title=f"[bold]Investigation {investigation_id[:8]}…[/bold]",
            border_style="blue"
        ))

        if inv.modules_executed:
            console.print(f"[dim]Modules:[/dim] {', '.join(inv.modules_executed)}")
    finally:
        db.close()


@investigate_group.command("list")
@click.option("--status", "-s", default=None, type=click.Choice(["pending", "running", "completed", "failed"]))
@click.option("--limit", "-l", default=20, show_default=True, help="Max rows to display.")
def investigate_list(status, limit):
    """List recent investigations."""
    init_db()
    db = get_session()
    try:
        query = db.query(Investigation)
        if status:
            query = query.filter(Investigation.status == status)
        invs = query.order_by(Investigation.start_time.desc()).limit(limit).all()

        if not invs:
            console.print("[dim]No investigations found.[/dim]")
            return

        table = Table(title="Investigations", border_style="dim")
        table.add_column("ID (short)", style="cyan", no_wrap=True)
        table.add_column("Target", style="yellow")
        table.add_column("Type", style="dim")
        table.add_column("Status")
        table.add_column("Risk", justify="right")
        table.add_column("Started")

        status_styles = {"completed": "green", "failed": "red", "running": "yellow", "pending": "blue"}
        for inv in invs:
            sc = status_styles.get(inv.status, "white")
            table.add_row(
                inv.id[:8] + "…",
                inv.seed_value[:40],
                inv.input_type,
                f"[{sc}]{inv.status}[/{sc}]",
                f"[bold]{inv.risk_score}[/bold]",
                str(inv.start_time)[:16]
            )
        console.print(table)
    finally:
        db.close()


@investigate_group.command("report")
@click.argument("investigation_id")
@click.option("--format", "-f", "fmt", default="html", type=click.Choice(["json", "csv", "html"]), show_default=True)
@click.option("--output", "-o", default=None, help="Output file path. Defaults to tri-netra-report-<id>.<ext>")
def investigate_report(investigation_id, fmt, output):
    """Generate an intelligence report for an investigation.

    \b
    Examples:
      tri-netra investigate report <id> --format html -o report.html
      tri-netra investigate report <id> --format json | python -m json.tool
    """
    init_db()
    _export_report(investigation_id, fmt, output, label=investigation_id[:8])


# ============================================================================
# scan  (shorthand alias — kept for backwards compatibility)
# ============================================================================

@cli.command("scan")
@click.option("--target", "-t", required=True, help="Target seed value.")
@click.option("--wait/--no-wait", default=True, show_default=True, help="Block until investigation completes.")
def scan(target, wait):
    """Quick shorthand: start investigation and optionally wait for results."""
    init_db()
    console.print(Panel(
        f"[bold cyan]Target:[/bold cyan] [yellow]{target}[/yellow]",
        title="[bold]👁️  Tri-Netra — Quick Scan[/bold]",
        border_style="cyan"
    ))

    inv_id = engine.start_investigation(target=target)
    console.print(f"[green][+] Investigation started![/green] ID: [bold cyan]{inv_id}[/bold cyan]")

    if wait:
        _poll_and_display(inv_id)


# ============================================================================
# modules
# ============================================================================

@cli.command("modules")
def list_modules():
    """List all available OSINT modules."""
    table = Table(title="Registered OSINT Modules", border_style="dim")
    table.add_column("Module ID", style="cyan")
    table.add_column("Module Name", style="bold white")
    table.add_column("Supported Inputs", style="green")
    table.add_column("Description", style="dim", max_width=50)

    for m in ALL_MODULES:
        table.add_row(m.module_id, m.name, ", ".join(m.supported_inputs), m.description)

    console.print(table)


# ============================================================================
# cases
# ============================================================================

@cli.group("cases")
def cases_group():
    """Manage investigation cases."""
    init_db()


@cases_group.command("list")
def cases_list():
    """List all cases."""
    db = get_session()
    try:
        cases = db.query(Case).order_by(Case.created_at.desc()).all()
        if not cases:
            console.print("[dim]No cases found.[/dim]")
            return

        table = Table(title="Cases", border_style="dim")
        table.add_column("ID (short)", style="cyan", no_wrap=True)
        table.add_column("Name", style="bold white")
        table.add_column("Status", style="green")
        table.add_column("Investigations", justify="right")
        table.add_column("Created")

        for c in cases:
            table.add_row(
                c.id[:8] + "…",
                c.name,
                c.status,
                str(len(c.investigations)),
                str(c.created_at)[:16]
            )
        console.print(table)
    finally:
        db.close()


@cases_group.command("create")
@click.option("--name", "-n", required=True, help="Case name.")
@click.option("--description", "-d", default=None, help="Case description.")
def cases_create(name, description):
    """Create a new investigation case."""
    db = get_session()
    try:
        c = Case(name=name, description=description)
        db.add(c)
        db.commit()
        console.print(f"[green]✔ Case created:[/green] [cyan]{c.id}[/cyan] — {c.name}")
    finally:
        db.close()


# ============================================================================
# Internal helpers
# ============================================================================

def _poll_and_display(inv_id: str):
    """Block, polling DB until investigation is done, then show results."""
    asyncio.run(_async_poll(inv_id))

    db = get_session()
    try:
        inv = db.query(Investigation).filter_by(id=inv_id).first()
        findings = db.query(Finding).filter_by(investigation_id=inv_id).all()
        entities = db.query(Entity).filter_by(investigation_id=inv_id).all()

        if not inv:
            return

        status_color = "green" if inv.status == "completed" else "red"
        console.print(f"\n[bold {status_color}]Investigation {inv.status.upper()}![/bold {status_color}]"
                      f"  Risk Score: [bold red]{inv.risk_score}/100[/bold red]\n")

        if entities:
            table = Table(title="Extracted Entities & Link Nodes", border_style="dim")
            table.add_column("Type", style="cyan")
            table.add_column("Value", style="yellow")
            table.add_column("Risk", justify="right")
            for e in entities:
                table.add_row(e.type, e.value, str(e.risk_score))
            console.print(table)

        if findings:
            sev_summary: dict = {}
            for f in findings:
                sev_summary[f.severity] = sev_summary.get(f.severity, 0) + 1
            summary_str = "  ".join(f"[bold]{k}[/bold]: {v}" for k, v in sorted(sev_summary.items()))
            console.print(f"[dim]Findings by severity:[/dim]  {summary_str}")
    finally:
        db.close()


async def _async_poll(inv_id: str):
    """Async polling loop shown with a spinner."""
    with console.status("[bold blue]Gathering intelligence from OSINT modules…[/bold blue]") as status:
        db = get_session()
        try:
            while True:
                await asyncio.sleep(2)
                inv = db.query(Investigation).filter_by(id=inv_id).first()
                if inv:
                    status.update(
                        f"[bold blue]Running…[/bold blue] "
                        f"[cyan]{inv.progress}%[/cyan]  "
                        f"— [dim]{', '.join((inv.modules_executed or [])[-3:])}[/dim]"
                    )
                    if inv.status in ("completed", "failed"):
                        break
        finally:
            db.close()


def _export_report(inv_id: str, fmt: str, output_path, label: str = "report"):
    """Generate and save/print report. Used by multiple CLI commands."""
    generators = {"json": generate_json, "csv": generate_csv, "html": generate_html}
    gen_fn = generators.get(fmt)
    if gen_fn is None:
        console.print(f"[red]Unknown format:[/red] {fmt}")
        sys.exit(1)

    with console.status(f"[bold blue]Generating {fmt.upper()} report…[/bold blue]"):
        content = gen_fn(inv_id)

    if content is None:
        console.print(f"[red]✘ Investigation not found:[/red] {inv_id}")
        sys.exit(1)

    if output_path is None:
        output_path = f"tri-netra-report-{label}.{fmt}"

    Path(output_path).write_text(content, encoding="utf-8")
    console.print(f"[green]✔ Report saved:[/green] [cyan]{output_path}[/cyan]")


# ============================================================================
# Entry point
# ============================================================================

if __name__ == '__main__':
    cli()
