"""Structured export pipeline for JSON and CSV scan reports."""

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def export_json(
    results: list[dict[str, Any]],
    filepath: str,
    target: str,
    total_ports_scanned: int,
    duration_seconds: float,
    scan_config: dict[str, Any] | None = None,
) -> str:
    """Export scan results and metadata to a structured JSON file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "generator": "Port-Scanner v2.0.0",
        "timestamp": datetime.now(UTC).isoformat(),
        "target": target,
        "summary": {
            "total_ports_scanned": total_ports_scanned,
            "open_ports_count": len(results),
            "duration_seconds": round(duration_seconds, 2),
        },
        "config": scan_config or {},
        "open_ports": results,
    }

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return str(path.resolve())


def export_csv(
    results: list[dict[str, Any]],
    filepath: str,
) -> str:
    """Export open port scan results to a formatted CSV file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "Target",
        "IP",
        "Port",
        "Protocol",
        "Status",
        "Service",
        "Latency_ms",
        "Banner",
        "TLS_Version",
        "TLS_Cipher",
        "TLS_Subject",
        "TLS_SANs",
        "Timestamp",
    ]

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for item in results:
            tls = item.get("tls") or {}
            sans = ", ".join(tls.get("san", [])) if tls.get("san") else ""

            writer.writerow(
                {
                    "Target": item.get("target", ""),
                    "IP": item.get("ip", ""),
                    "Port": item.get("port", ""),
                    "Protocol": item.get("protocol", "tcp"),
                    "Status": item.get("status", "OPEN"),
                    "Service": item.get("service", "unknown"),
                    "Latency_ms": item.get("latency_ms", ""),
                    "Banner": item.get("banner") or "",
                    "TLS_Version": tls.get("version", ""),
                    "TLS_Cipher": tls.get("cipher", ""),
                    "TLS_Subject": tls.get("subject", ""),
                    "TLS_SANs": sans,
                    "Timestamp": item.get("timestamp", ""),
                }
            )

    return str(path.resolve())
