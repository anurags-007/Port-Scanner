"""Rich-powered terminal user interface and CLI entry point."""

import argparse
import asyncio
import sys
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.theme import Theme

from port_scanner.engine import AsyncPortScanner
from port_scanner.exporter import export_csv, export_json
from port_scanner.parser import COMMON_PORTS, parse_ports, parse_targets

custom_theme = Theme(
    {
        "info": "cyan",
        "warning": "yellow",
        "error": "bold red",
        "success": "bold green",
        "port": "bold magenta",
        "banner": "italic bright_black",
    }
)

console = Console(theme=custom_theme)


def build_results_table(open_ports: list[dict[str, Any]], target_title: str) -> Table:
    """Build a styled Rich Table for scan results."""
    table = Table(
        title=f"\n[bold green]Scan Results for {target_title}[/bold green]",
        header_style="bold cyan",
        show_lines=True,
        expand=False,
    )
    table.add_column("Target/IP", style="cyan")
    table.add_column("Port", style="port", justify="right")
    table.add_column("Status", style="success")
    table.add_column("Service", style="info")
    table.add_column("Latency", justify="right")
    table.add_column("Banner / Version / TLS", style="banner")

    for item in open_ports:
        port_str = str(item["port"])
        latency_str = f"{item['latency_ms']}ms" if "latency_ms" in item else "-"

        banner_display = item.get("banner") or ""
        tls = item.get("tls")
        if tls:
            tls_badge = f"[magenta][{tls.get('version', 'TLS')}|{tls.get('cipher', '')}][/magenta]"
            if tls.get("san"):
                san_str = f" SAN: {', '.join(tls['san'][:2])}"
                tls_badge += san_str
            banner_display = f"{tls_badge} {banner_display}".strip()

        if not banner_display:
            banner_display = "[dim]-[/dim]"

        table.add_row(
            f"{item.get('target', '')}\n[dim]{item.get('ip', '')}[/dim]",
            port_str,
            item.get("status", "OPEN"),
            item.get("service", "unknown"),
            latency_str,
            banner_display,
        )

    return table


async def run_cli_scan(args: argparse.Namespace) -> None:
    """Asynchronous CLI scan controller with live Rich progress and dynamic table display."""
    # 1. Parse targets
    try:
        targets_list = parse_targets(args.target, allow_private=True)
    except ValueError as e:
        console.print(f"[error]Target Error:[/error] {e}")
        sys.exit(1)

    # 2. Parse ports
    try:
        ports_list = parse_ports(port_arg=args.ports, top=args.top)
    except ValueError as e:
        console.print(f"[error]Port Error:[/error] {e}")
        sys.exit(1)

    total_tasks = len(targets_list) * len(ports_list)
    target_summary = ", ".join(f"{t['raw']} ({t['ip']})" for t in targets_list[:3])
    if len(targets_list) > 3:
        target_summary += f" ... (+{len(targets_list) - 3} more)"

    # Print Configuration Panel
    port_range_desc = f"{len(ports_list)} ports"
    if args.top:
        port_range_desc += f" (Top {args.top} preset)"
    elif args.ports:
        port_range_desc += f" (Specified: {args.ports})"
    else:
        port_range_desc += " (Default: 1-1024)"

    console.print(
        Panel(
            f"[info]Targets:[/info] {target_summary}\n"
            f"[info]Port Scope:[/info] {port_range_desc}\n"
            f"[info]Concurrency:[/info] {args.concurrency} workers (asyncio event loop)\n"
            f"[info]Socket Timeout:[/info] {args.timeout}s\n"
            f"[info]TLS Probing:[/info] {'Enabled' if not args.no_tls else 'Disabled'}",
            title="[bold blue]⚡ Modern Port Scanner v2.0.0[/bold blue]",
            expand=False,
        )
    )

    scanner = AsyncPortScanner(
        targets=targets_list,
        ports=ports_list,
        concurrency=args.concurrency,
        timeout=args.timeout,
        enable_tls=not args.no_tls,
        probe_services=True,
    )

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=None),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )

    task_id = progress.add_task("[cyan]Scanning network ports...", total=total_tasks)
    open_ports: list[dict[str, Any]] = []

    with progress:
        async for event in scanner.scan_stream():
            if event["event"] == "port_open":
                open_ports.append(event["data"])
                port_data = event["data"]
                progress.console.print(
                    f"  [success]✔ OPEN[/success] [port]{port_data['port']}[/port] "
                    f"([info]{port_data['service']}[/info]) - "
                    f"[dim]{port_data['ip']}[/dim] in {port_data['latency_ms']}ms"
                )
                progress.update(task_id, completed=event["completed"])
            elif event["event"] == "progress":
                progress.update(task_id, completed=event["completed"])
            elif event["event"] == "complete":
                progress.update(task_id, completed=total_tasks)

    # Display final summary table
    if not open_ports:
        console.print("\n[warning]No open ports discovered.[/warning]")
    else:
        results_table = build_results_table(open_ports, target_summary)
        console.print(results_table)

    console.print(
        f"\n[success]Scan complete.[/success] Found [bold]{len(open_ports)}[/bold] open port(s) "
        f"across [bold]{len(targets_list)}[/bold] host(s)."
    )

    # Handle Exports
    if args.output_json:
        saved_path = export_json(
            open_ports,
            args.output_json,
            target=target_summary,
            total_ports_scanned=total_tasks,
            duration_seconds=scanner.run() if False else 0.0,
            scan_config={
                "concurrency": args.concurrency,
                "timeout": args.timeout,
                "ports": args.ports or args.top or "1-1024",
            },
        )
        console.print(f"[info]JSON Report saved:[/info] {saved_path}")

    if args.output_csv:
        saved_path = export_csv(open_ports, args.output_csv)
        console.print(f"[info]CSV Report saved:[/info] {saved_path}")


def main() -> None:
    """CLI argument parser and entrypoint."""
    parser = argparse.ArgumentParser(
        description="⚡ Modern High-Performance Asynchronous Port Scanner v2.0.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py scanme.nmap.org --top 20
  python scanner.py 192.168.1.1 -p 80,443,8080 -c 200
  python scanner.py 10.0.0.0/28 -p 22,80,443,8000-8100 --output-json results.json
  python scanner.py --web --port 8000
        """,
    )
    parser.add_argument("target", nargs="?", help="Target host, IP, comma list, or CIDR (e.g. 192.168.1.0/28)")
    parser.add_argument("-p", "--ports", help="Port range/list (e.g. '80,443', '1-1000', or '22,80,8000-8100')")
    parser.add_argument("--top", choices=list(COMMON_PORTS.keys()), help="Scan top X common ports (10, 20, 50, 100)")
    parser.add_argument(
        "-c",
        "--concurrency",
        "-t",
        "--threads",
        type=int,
        default=500,
        dest="concurrency",
        help="Concurrency limit / max simultaneous connections (default: 500)",
    )
    parser.add_argument("-w", "--timeout", type=float, default=1.5, help="Socket timeout in seconds (default: 1.5)")
    parser.add_argument("--output-json", help="Path to export results as structured JSON")
    parser.add_argument("--output-csv", help="Path to export results as CSV")
    parser.add_argument("--no-tls", action="store_true", help="Disable SSL/TLS certificate inspection on HTTPS ports")
    parser.add_argument("--web", action="store_true", help="Launch the Web UI dashboard and REST API")
    parser.add_argument("--host", default="0.0.0.0", help="Web UI host binding (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Web UI port (default: 8000)")

    args = parser.parse_args()

    # Web Mode
    if args.web:
        console.print(
            Panel(
                f"[success]Launching Web UI at:[/success] [bold cyan]http://{args.host}:{args.port}[/bold cyan]\n"
                f"[dim]Press Ctrl+C to terminate the web server.[/dim]",
                title="[bold blue]Port Scanner Web Server[/bold blue]",
            )
        )
        import uvicorn

        uvicorn.run("web.app:app", host=args.host, port=args.port, reload=False)
        return

    # Interactive Target Prompt if missing
    if not args.target:
        try:
            args.target = console.input("[bold cyan]Enter target host (IP/Domain/CIDR): [/]").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[warning]Scan cancelled by user.[/warning]")
            sys.exit(0)

        if not args.target:
            console.print("[error]Error:[/error] Target host is required.")
            sys.exit(1)

    try:
        asyncio.run(run_cli_scan(args))
    except KeyboardInterrupt:
        console.print("\n[warning]Scan interrupted by user. Exiting cleanly.[/warning]")
        sys.exit(0)


if __name__ == "__main__":
    main()
