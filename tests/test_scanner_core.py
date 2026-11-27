"""Integration tests for AsyncPortScanner core engine, probing, and exports."""

import asyncio
import csv
import json
from pathlib import Path

import pytest

from port_scanner.engine import AsyncPortScanner
from port_scanner.exporter import export_csv, export_json


async def handle_mock_ssh(reader, writer):
    """Mock SSH server sending protocol version string."""
    try:
        writer.write(b"SSH-2.0-MockOpenSSH_8.9\r\n")
        await writer.drain()
        await asyncio.sleep(0.2)
    except (asyncio.CancelledError, OSError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def handle_mock_http(reader, writer):
    """Mock HTTP server responding to HEAD requests."""
    try:
        data = await reader.read(1024)
        if b"HEAD" in data or b"GET" in data:
            response = b"HTTP/1.1 200 OK\r\nServer: MockNginx/1.24\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            writer.write(response)
            await writer.drain()
    except (asyncio.CancelledError, OSError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_mock_services_scan():
    # Start mock servers on ephemeral loopback ports
    ssh_server = await asyncio.start_server(handle_mock_ssh, "127.0.0.1", 0)
    ssh_port = ssh_server.sockets[0].getsockname()[1]

    http_server = await asyncio.start_server(handle_mock_http, "127.0.0.1", 0)
    http_port = http_server.sockets[0].getsockname()[1]

    # Pick an unused closed port
    closed_port = 59999

    try:
        scanner = AsyncPortScanner(
            targets="127.0.0.1",
            ports=[ssh_port, http_port, closed_port],
            concurrency=10,
            timeout=1.0,
            enable_tls=False,
            allow_private=True,
        )

        result = await scanner.run()
        open_ports = result["open_ports"]

        # Verify 2 open ports detected
        assert len(open_ports) == 2

        ports_map = {p["port"]: p for p in open_ports}
        assert ssh_port in ports_map
        assert http_port in ports_map
        assert closed_port not in ports_map

        # Verify SSH service & banner detection
        ssh_result = ports_map[ssh_port]
        assert ssh_result["status"] == "OPEN"
        assert ssh_result["service"] == "ssh"
        assert "MockOpenSSH_8.9" in (ssh_result["banner"] or "")

        # Verify HTTP service & banner detection
        http_result = ports_map[http_port]
        assert http_result["status"] == "OPEN"
        assert http_result["service"] == "http"
        assert "MockNginx/1.24" in (http_result["banner"] or "")

    finally:
        ssh_server.close()
        http_server.close()
        await ssh_server.wait_closed()
        await http_server.wait_closed()


def test_exporter_json_and_csv(tmp_path: Path):
    mock_data = [
        {
            "target": "example.com",
            "ip": "93.184.216.34",
            "port": 80,
            "protocol": "tcp",
            "status": "OPEN",
            "service": "http",
            "latency_ms": 23.4,
            "banner": "ECS (dcb/7F83)",
            "tls": None,
            "timestamp": "2026-11-27T18:00:00Z",
        },
        {
            "target": "example.com",
            "ip": "93.184.216.34",
            "port": 443,
            "protocol": "tcp",
            "status": "OPEN",
            "service": "https",
            "latency_ms": 28.1,
            "banner": None,
            "tls": {
                "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "subject": "CN=example.com",
                "san": ["example.com", "www.example.com"],
            },
            "timestamp": "2026-11-27T18:00:00Z",
        },
    ]

    # Test JSON Export
    json_path = tmp_path / "results.json"
    export_json(mock_data, str(json_path), target="example.com", total_ports_scanned=2, duration_seconds=0.5)

    assert json_path.exists()
    with open(json_path, encoding="utf-8") as f:
        parsed_json = json.load(f)
    assert parsed_json["target"] == "example.com"
    assert len(parsed_json["open_ports"]) == 2
    assert parsed_json["summary"]["open_ports_count"] == 2

    # Test CSV Export
    csv_path = tmp_path / "results.csv"
    export_csv(mock_data, str(csv_path))

    assert csv_path.exists()
    with open(csv_path, encoding="utf-8") as f:
        reader = list(csv.DictReader(f))
    assert len(reader) == 2
    assert reader[0]["Port"] == "80"
    assert reader[1]["TLS_Version"] == "TLSv1.3"
    assert "www.example.com" in reader[1]["TLS_SANs"]
