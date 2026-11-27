"""FastAPI Web Application providing REST API and real-time SSE scan streaming."""

import asyncio
import json
import os
import time
from collections import defaultdict
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from port_scanner.engine import AsyncPortScanner
from port_scanner.parser import parse_ports, parse_targets

# Configuration from Environment Variables
MAX_PORTS_WEB = int(os.getenv("MAX_PORTS_WEB", "100"))
MAX_CONCURRENCY_WEB = int(os.getenv("MAX_CONCURRENCY_WEB", "50"))
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "10"))
ALLOW_PRIVATE_NETWORKS = os.getenv("ALLOW_PRIVATE_NETWORKS", "false").lower() in ("true", "1", "yes")
SCAN_ACCESS_KEY = os.getenv("SCAN_ACCESS_KEY", "").strip()

app = FastAPI(
    title="Port-Scanner Web API",
    version="2.0.0",
    description="High-performance asynchronous network port scanner with real-time streaming.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Sliding window rate limiter state: IP -> list of timestamps
client_requests: dict[str, list[float]] = defaultdict(list)


def check_rate_limit_and_auth(request: Request, key_header: str | None = None, key_query: str | None = None):
    """Enforce abuse guardrails: optional API access key and IP-based rate limiting."""
    # 1. Access Key validation if configured
    if SCAN_ACCESS_KEY:
        provided_key = key_header or key_query
        if provided_key != SCAN_ACCESS_KEY:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized. A valid access key is required to use this scanner service.",
            )

    # 2. IP Rate Limiting
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()
    recent = [t for t in client_requests[client_ip] if now - t < 60.0]
    client_requests[client_ip] = recent

    if len(recent) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Maximum {RATE_LIMIT_PER_MIN} scans allowed per minute per IP address.",
        )

    client_requests[client_ip].append(now)


class ScanRequest(BaseModel):
    target: str = Field(..., description="Target domain, IP, or CIDR block")
    ports: str | None = Field(None, description="Port range or comma-separated list e.g. '80,443' or '1-100'")
    top: str | None = Field(None, description="Common ports preset: '10', '20', '50', or '100'")
    timeout: float = Field(1.5, ge=0.2, le=5.0, description="Socket connection timeout in seconds")
    enable_tls: bool = Field(True, description="Enable TLS certificate inspection")


@app.get("/health")
async def health_check():
    """Health status and service guardrail limits."""
    return {
        "status": "ok",
        "version": "2.0.0",
        "limits": {
            "max_ports_web": MAX_PORTS_WEB,
            "max_concurrency_web": MAX_CONCURRENCY_WEB,
            "rate_limit_per_min": RATE_LIMIT_PER_MIN,
            "allow_private_networks": ALLOW_PRIVATE_NETWORKS,
            "auth_required": bool(SCAN_ACCESS_KEY),
        },
    }


@app.post("/api/scan")
async def scan_endpoint(
    body: ScanRequest,
    request: Request,
    x_scan_key: str | None = Header(None),
):
    """Execute asynchronous scan and return complete results."""
    check_rate_limit_and_auth(request, key_header=x_scan_key)

    # Validate target
    try:
        targets_list = parse_targets(body.target, allow_private=ALLOW_PRIVATE_NETWORKS, max_hosts=16)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    # Validate ports
    try:
        ports_list = parse_ports(port_arg=body.ports, top=body.top)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    total_tasks = len(targets_list) * len(ports_list)
    if total_tasks > MAX_PORTS_WEB:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Requested {total_tasks} scan tasks, exceeding web limit of {MAX_PORTS_WEB}. "
            f"Please narrow your target/port scope or use the CLI for unrestricted scanning.",
        )

    scanner = AsyncPortScanner(
        targets=targets_list,
        ports=ports_list,
        concurrency=min(MAX_CONCURRENCY_WEB, 50),
        timeout=body.timeout,
        enable_tls=body.enable_tls,
        allow_private=ALLOW_PRIVATE_NETWORKS,
    )

    result = await scanner.run()
    return {
        "status": "success",
        "target": body.target,
        "total_ports_scanned": total_tasks,
        "open_ports_count": len(result["open_ports"]),
        "duration_seconds": result["duration_seconds"],
        "open_ports": result["open_ports"],
    }


@app.get("/api/scan/stream")
async def scan_stream_endpoint(
    request: Request,
    target: str = Query(..., description="Target host, IP, or CIDR"),
    ports: str | None = Query(None, description="Port list or range"),
    top: str | None = Query(None, description="Preset top ports (10, 20, 50, 100)"),
    timeout: float = Query(1.5, ge=0.2, le=5.0),
    enable_tls: bool = Query(True),
    key: str | None = Query(None),
    x_scan_key: str | None = Header(None),
):
    """Real-time Server-Sent Events (SSE) streaming scan results."""
    check_rate_limit_and_auth(request, key_header=x_scan_key, key_query=key)

    try:
        targets_list = parse_targets(target, allow_private=ALLOW_PRIVATE_NETWORKS, max_hosts=16)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    try:
        ports_list = parse_ports(port_arg=ports, top=top)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    total_tasks = len(targets_list) * len(ports_list)
    if total_tasks > MAX_PORTS_WEB:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Requested {total_tasks} scan tasks, exceeding web limit of {MAX_PORTS_WEB}.",
        )

    scanner = AsyncPortScanner(
        targets=targets_list,
        ports=ports_list,
        concurrency=min(MAX_CONCURRENCY_WEB, 50),
        timeout=timeout,
        enable_tls=enable_tls,
        allow_private=ALLOW_PRIVATE_NETWORKS,
    )

    async def sse_generator():
        try:
            async for event in scanner.scan_stream():
                event_type = event.get("event", "message")
                payload = json.dumps(event)
                yield f"event: {event_type}\ndata: {payload}\n\n"
        except asyncio.CancelledError:
            pass

    return StreamingResponse(
        sse_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# Serve Static Front-End
static_dir = Path(__file__).parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(str(static_dir / "index.html"))
