"""Integration tests for FastAPI Web endpoints and SSE streaming."""

from fastapi.testclient import TestClient

from web.app import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["version"] == "2.0.0"
    assert "limits" in data
    assert "max_ports_web" in data["limits"]


def test_index_html_served():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert "Port-Scanner" in response.text


def test_scan_validation_errors():
    # Empty target
    resp = client.post("/api/scan", json={"target": ""})
    assert resp.status_code == 400

    # Invalid port range format
    resp = client.post("/api/scan", json={"target": "1.1.1.1", "ports": "invalid-ports"})
    assert resp.status_code == 400


def test_scan_task_limit_enforced():
    # Exceeding MAX_PORTS_WEB (default 100)
    resp = client.post("/api/scan", json={"target": "1.1.1.1", "ports": "1-200"})
    assert resp.status_code == 400
    assert "exceeding web limit" in resp.json()["detail"]


def test_scan_stream_endpoint():
    with client.stream("GET", "/api/scan/stream?target=1.1.1.1&ports=80,443") as response:
        assert response.status_code == 200
        assert "text/event-stream" in response.headers.get("content-type", "")
        # Read initial SSE events
        lines = []
        for line in response.iter_lines():
            if line:
                lines.append(line)
            if len(lines) >= 4:
                break
        assert any("event:" in line for line in lines)
