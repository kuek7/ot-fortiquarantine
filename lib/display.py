"""Rich terminal UI helpers."""
from __future__ import annotations
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
from .models import Finding, Asset

console = Console()

_SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
    "UNKNOWN": "dim",
}

_CRIT_COLOR = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
}


def sev_badge(severity: str) -> Text:
    color = _SEV_COLOR.get(severity.upper(), "white")
    return Text(f" {severity.upper()} ", style=f"bold white on {color.split()[0] if 'on' not in color else color}")


def _asset_row(asset: Optional[Asset], role: str) -> tuple:
    if not asset:
        return (role.capitalize(), "—", "—", "—", "—", "—")
    crit = (asset.criticality or "unknown").lower()
    crit_style = _CRIT_COLOR.get(crit, "white")
    return (
        role.capitalize(),
        asset.name or "—",
        ", ".join(asset.ip_addresses) or "—",
        asset.asset_type or "—",
        Text(crit.capitalize(), style=crit_style),
        str(asset.purdue_level) if asset.purdue_level is not None else "—",
    )


def show_finding(finding: Finding) -> None:
    """Print a formatted finding summary panel."""
    sev = sev_badge(finding.severity)

    header = Text()
    header.append(f"[{finding.finding_type.upper()}] ", style="bold dim")
    header.append(finding.title, style="bold")

    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
    table.add_column("Field", style="dim", width=16)
    table.add_column("Value")

    table.add_row("ID", Text(finding.id, style="dim"))
    table.add_row("Severity", sev)
    table.add_row("First seen", finding.first_seen or "—")
    table.add_row("Last seen", finding.last_seen or "—")
    if finding.protocol:
        proto = finding.protocol
        if finding.port:
            proto += f"/{finding.port}"
        table.add_row("Protocol", proto)
    if finding.policy_name:
        table.add_row("Policy", finding.policy_name)
    if finding.cve_ids:
        table.add_row("CVEs", ", ".join(finding.cve_ids))
    if finding.description:
        desc = finding.description[:200] + ("…" if len(finding.description) > 200 else "")
        table.add_row("Description", desc)

    console.print(Panel(table, title=header, border_style="blue"))

    # Asset table
    if finding.source_asset or finding.destination_asset:
        at = Table(title="Involved Assets", box=box.ROUNDED, show_lines=True)
        at.add_column("Role", style="bold", width=14)
        at.add_column("Name")
        at.add_column("IP Address(es)")
        at.add_column("Type")
        at.add_column("Criticality")
        at.add_column("Purdue", justify="center")

        if finding.source_asset:
            at.add_row(*_asset_row(finding.source_asset, "source"))
        if finding.destination_asset:
            at.add_row(*_asset_row(finding.destination_asset, "destination"))
        console.print(at)
    elif finding.source_ip or finding.destination_ip:
        console.print(
            f"[dim]Source IP:[/dim] {finding.source_ip or '—'}  "
            f"[dim]Destination IP:[/dim] {finding.destination_ip or '—'}"
        )
        console.print(
            "[yellow]Warning:[/yellow] IP addresses found but no asset records — "
            "the OT sensor may not have identified these devices."
        )


def show_recommendation(asset: Asset, role: str, reasoning: str) -> None:
    """Print the recommended quarantine target."""
    text = Text()
    text.append("Recommended target: ", style="bold")
    text.append(asset.display_name, style="bold green")
    text.append(f"  ({role})\n", style="dim")
    text.append(reasoning, style="italic dim")
    console.print(Panel(text, title="[bold]Quarantine Recommendation[/bold]", border_style="green"))


def show_success(ip: str, group: str, fmg_url: str) -> None:
    console.print(
        Panel(
            f"[bold green]✓ Quarantine applied[/bold green]\n\n"
            f"  IP address  : [bold]{ip}[/bold]\n"
            f"  Group       : [bold]{group}[/bold]\n"
            f"  FortiManager: {fmg_url}\n\n"
            f"  Next step: verify the policy is installed on all managed firewalls.",
            border_style="green",
        )
    )


def show_error(msg: str) -> None:
    console.print(Panel(f"[bold red]Error:[/bold red] {msg}", border_style="red"))
