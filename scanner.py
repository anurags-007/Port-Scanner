import socket
import concurrent.futures
import argparse
import sys
import time
import json
import csv
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.live import Live
from rich.theme import Theme

# Custom theme for professional aesthetics
custom_theme = Theme({
    "info": "cyan",
    "warning": "yellow",
    "error": "bold red",
    "success": "bold green",
    "port": "bold magenta",
})

console = Console(theme=custom_theme)

class PortScanner:
    def __init__(self, target, start_port, end_port, threads=100, timeout=1.0):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.threads = threads
        self.timeout = timeout
        self.open_ports = []
        self.target_ip = None

    def resolve_target(self):
        """Resolve hostname to IP address."""
        try:
            self.target_ip = socket.gethostbyname(self.target)
            return True
        except socket.gaierror:
            return False

    def grab_banner(self, port):
        """Attempt to grab service banner."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)  # Slightly longer for banner grabbing
                s.connect((self.target_ip, port))
                # Send a generic probe for some services
                if port == 80:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                elif port == 443:
                    # HTTPS is harder with raw sockets, but we can try
                    pass
                
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                return banner
        except:
            return None

    def scan_port(self, port):
        """Scan a single port."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                result = s.connect_ex((self.target_ip, port))
                if result == 0:
                    try:
                        service = socket.getservbyport(port, "tcp")
                    except:
                        service = "unknown"
                    
                    banner = self.grab_banner(port)
                    return {
                        "port": port,
                        "status": "OPEN",
                        "service": service,
                        "banner": banner[:50] + "..." if banner and len(banner) > 50 else banner
                    }
        except Exception:
            pass
        return None

    def run(self):
        """Execute the scan using threading."""
        if not self.resolve_target():
            console.print(f"[error]Error:[/error] Could not resolve target: [info]{self.target}[/info]")
            return

        # Use the provided ports list
        ports = self.ports_to_scan
        total_ports = len(ports)

        console.print(Panel(
            f"[info]Target:[/info] {self.target} ({self.target_ip})\n"
            f"[info]Range:[/info] {self.start_port} - {self.end_port}\n"
            f"[info]Threads:[/info] {self.threads}\n"
            f"[info]Timeout:[/info] {self.timeout}s",
            title="[bold blue]Scan Configuration[/bold blue]",
            expand=False
        ))

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=None),
            TaskProgressColumn(),
            console=console,
            transient=True
        ) as progress:
            task = progress.add_task(f"[cyan]Scanning ports...", total=total_ports)
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self.scan_port, port): port for port in ports}
                
                for future in concurrent.futures.as_completed(futures):
                    result = future.result()
                    if result:
                        self.open_ports.append(result)
                    progress.advance(task)

        self.display_results()

    def display_results(self):
        """Display the scan results in a table."""
        if not self.open_ports:
            console.print("\n[warning]No open ports found.[/warning]")
            return

        # Sort ports numerically
        self.open_ports.sort(key=lambda x: x["port"])

        table = Table(
            title=f"\n[bold green]Scan Results for {self.target}[/bold green]",
            header_style="bold cyan",
            show_lines=True
        )
        table.add_column("Port", style="port", justify="right")
        table.add_column("Status", style="success")
        table.add_column("Service", style="info")
        table.add_column("Banner/Version", style="italic")

        for p in self.open_ports:
            table.add_row(
                str(p["port"]),
                p["status"],
                p["service"],
                p["banner"] if p["banner"] else "[dim]-[/dim]"
            )

        console.print(table)
        console.print(f"\n[success]Scan complete.[/success] Found [bold]{len(self.open_ports)}[/bold] open ports.")

COMMON_PORTS = {
    "10": [21, 22, 23, 25, 80, 110, 139, 443, 445, 3389],
    "20": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443],
}

def main():
    parser = argparse.ArgumentParser(description="Modern High-Performance Port Scanner")
    parser.add_argument("target", nargs='?', help="Target host (IP or domain)")
    parser.add_argument("-p", "--ports", help="Port range (e.g., 80,443 or 1-1000)")
    parser.add_argument("--top", choices=["10", "20"], help="Scan top X most common ports")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of concurrent threads")
    parser.add_argument("-w", "--timeout", type=float, default=1.0, help="Socket timeout in seconds")
    
    args = parser.parse_args()

    # If target is missing, prompt the user
    if not args.target:
        args.target = console.input("[bold cyan]Enter target host (IP/Domain): [/]")
        if not args.target:
            console.print("[error]Error:[/error] Target host is required.")
            sys.exit(1)
    
    # Strip whitespace to prevent resolution errors
    args.target = args.target.strip()

    # Determine ports to scan
    if args.top:
        ports_list = COMMON_PORTS[args.top]
        start_port = min(ports_list)
        end_port = max(ports_list)
        # For top ports, we'll override the range logic in run() or modify run()
    elif args.ports:
        try:
            if "-" in args.ports:
                start_port, end_port = map(int, args.ports.split("-"))
            else:
                start_port = end_port = int(args.ports)
        except ValueError:
            console.print("[error]Error:[/error] Invalid port range format. Use 'start-end' or a single number.")
            sys.exit(1)
    else:
        # Default range
        start_port, end_port = 1, 1024

    scanner = PortScanner(args.target, start_port, end_port, threads=args.threads, timeout=args.timeout)
    
    # If using top ports, we need to pass the list explicitly
    if args.top:
        scanner.ports_to_scan = COMMON_PORTS[args.top]
    else:
        scanner.ports_to_scan = range(start_port, end_port + 1)
    
    start_time = time.time()
    scanner.run()
    end_time = time.time()
    
    console.print(f"[dim]Total time elapsed: {end_time - start_time:.2f} seconds[/dim]")

if __name__ == "__main__":
    main()
