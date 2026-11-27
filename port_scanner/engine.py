"""High-throughput asynchronous port scanning engine using asyncio and non-blocking sockets."""

import asyncio
import time
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any

from port_scanner.parser import parse_ports, parse_targets
from port_scanner.probes import (
    TLS_COMMON_PORTS,
    inspect_tls,
    probe_single_connection,
    resolve_service_name,
)


class AsyncPortScanner:
    """Enterprise-grade asynchronous network scanner with concurrency throttling and single-socket probing."""

    def __init__(
        self,
        targets: str | list[dict[str, Any]],
        ports: list[int] | None = None,
        concurrency: int = 500,
        timeout: float = 1.5,
        enable_tls: bool = True,
        probe_services: bool = True,
        allow_private: bool = True,
        max_hosts: int = 256,
    ):
        if isinstance(targets, str):
            self.resolved_targets = parse_targets(targets, allow_private=allow_private, max_hosts=max_hosts)
        else:
            self.resolved_targets = targets

        self.ports = ports if ports is not None else parse_ports()
        self.concurrency = max(1, min(concurrency, 5000))
        self.timeout = max(0.1, timeout)
        self.enable_tls = enable_tls
        self.probe_services = probe_services
        self.semaphore = asyncio.Semaphore(self.concurrency)
        self.open_ports: list[dict[str, Any]] = []

    async def _scan_single_port(self, target_info: dict[str, Any], port: int) -> dict[str, Any] | None:
        """Attempt non-blocking TCP connect, passive & active banner grab, and TLS inspection."""
        target_ip = target_info["ip"]
        raw_target = target_info.get("raw", target_ip)

        async with self.semaphore:
            start_time = time.perf_counter()
            try:
                # 1. Single TCP connection lifecycle
                conn = asyncio.open_connection(target_ip, port)
                reader, writer = await asyncio.wait_for(conn, timeout=self.timeout)
                latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            except (TimeoutError, ConnectionRefusedError, OSError):
                return None

            probe_result = {"service": resolve_service_name(port), "banner": None}

            try:
                # 2. Probe over existing connection
                if self.probe_services:
                    probe_result = await probe_single_connection(reader, writer, raw_target, port, timeout=self.timeout)
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except OSError:
                    pass

            # 3. TLS Inspection for encrypted services
            tls_data = None
            if self.enable_tls and (
                port in TLS_COMMON_PORTS or probe_result.get("service") in ("https", "imaps", "pop3s", "smtps")
            ):
                tls_data = await inspect_tls(target_ip, port, timeout=min(2.0, self.timeout))

            return {
                "target": raw_target,
                "ip": target_ip,
                "port": port,
                "protocol": "tcp",
                "status": "OPEN",
                "service": probe_result.get("service", "unknown"),
                "banner": probe_result.get("banner"),
                "latency_ms": latency_ms,
                "tls": tls_data,
                "timestamp": datetime.now(UTC).isoformat(),
            }

    async def scan_stream(self) -> AsyncGenerator[dict[str, Any], None]:
        """Stream scan lifecycle events, progress, and discovered open ports asynchronously."""
        total_tasks = len(self.resolved_targets) * len(self.ports)
        self.open_ports = []
        start_time = time.perf_counter()

        yield {
            "event": "start",
            "total_tasks": total_tasks,
            "targets_count": len(self.resolved_targets),
            "ports_count": len(self.ports),
            "concurrency": self.concurrency,
            "timeout": self.timeout,
        }

        tasks = []
        for target in self.resolved_targets:
            for port in self.ports:
                tasks.append(self._scan_single_port(target, port))

        for completed_count, coro in enumerate(asyncio.as_completed(tasks), 1):
            result = await coro

            if result:
                self.open_ports.append(result)
                yield {
                    "event": "port_open",
                    "data": result,
                    "completed": completed_count,
                    "total": total_tasks,
                }
            else:
                if completed_count % 25 == 0 or completed_count == total_tasks:
                    yield {
                        "event": "progress",
                        "completed": completed_count,
                        "total": total_tasks,
                        "open_count": len(self.open_ports),
                    }

        duration = time.perf_counter() - start_time
        self.open_ports.sort(key=lambda x: (x["ip"], x["port"]))

        yield {
            "event": "complete",
            "open_ports": self.open_ports,
            "duration_seconds": round(duration, 2),
            "total_scanned": total_tasks,
        }

    async def run(self) -> dict[str, Any]:
        """Execute scan and return aggregated results."""
        start_time = time.perf_counter()
        async for _ in self.scan_stream():
            pass
        duration = time.perf_counter() - start_time

        return {
            "targets": self.resolved_targets,
            "total_ports_scanned": len(self.resolved_targets) * len(self.ports),
            "open_ports": self.open_ports,
            "duration_seconds": round(duration, 2),
        }
