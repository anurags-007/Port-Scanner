"""Service discovery, banner grabbing, active probing, and TLS inspection."""

import asyncio
import re
import socket
import ssl
from typing import Any

WELL_KNOWN_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "http-dev",
    3306: "mysql",
    3389: "ms-wbt-server",
    5000: "http-alt",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9090: "prometheus",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
    27018: "mongodb",
}

TLS_COMMON_PORTS = {443, 465, 636, 853, 990, 993, 995, 2376, 8443, 9443}


def resolve_service_name(port: int) -> str:
    """Resolve port number to standard service name."""
    if port in WELL_KNOWN_SERVICES:
        return WELL_KNOWN_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


async def probe_single_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target: str,
    port: int,
    timeout: float = 1.5,
) -> dict[str, Any]:
    """Inspect banner and service over an already connected TCP socket without reconnecting.

    1. Passive probe: Waits shortly for servers that speak first (SSH, FTP, SMTP, MySQL).
    2. Active probe: If no passive response, sends protocol-specific probes (HTTP HEAD, Redis PING, etc.).
    """
    banner: str | None = None
    detected_service = resolve_service_name(port)

    # 1. Passive read (short timeout e.g. 0.6s)
    try:
        passive_data = await asyncio.wait_for(reader.read(1024), timeout=min(0.6, timeout))
        if passive_data:
            text = passive_data.decode("utf-8", errors="ignore").strip()
            if text:
                banner = text
                # Protocol identification from banner
                if text.startswith("SSH-"):
                    detected_service = "ssh"
                elif text.startswith("220"):
                    if "ftp" in text.lower() or port == 21:
                        detected_service = "ftp"
                    else:
                        detected_service = "smtp"
                elif text.startswith("+OK"):
                    detected_service = "pop3"
                elif text.startswith("* OK"):
                    detected_service = "imap"
                elif (
                    b"mysql" in passive_data.lower() or len(passive_data) > 4 and passive_data[4:5] in (b"\n", b"\x0b")
                ):
                    detected_service = "mysql"
    except (TimeoutError, ConnectionResetError, OSError):
        pass

    # 2. Active probe if no passive banner obtained
    if not banner and not writer.is_closing():
        try:
            # Active probe for Redis
            if port == 6379 or detected_service == "redis":
                writer.write(b"PING\r\n")
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(512), timeout=min(0.8, timeout))
                decoded = resp.decode("utf-8", errors="ignore").strip()
                if "+PONG" in decoded or "-NOAUTH" in decoded or "-ERR" in decoded:
                    detected_service = "redis"
                    banner = decoded

            # Active probe for Memcached
            elif port == 11211 or detected_service == "memcached":
                writer.write(b"version\r\n")
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(512), timeout=min(0.8, timeout))
                decoded = resp.decode("utf-8", errors="ignore").strip()
                if "VERSION" in decoded:
                    detected_service = "memcached"
                    banner = decoded

            # Active probe for HTTP / Web services or unknown general services
            elif port not in TLS_COMMON_PORTS:
                probe_req = (
                    f"HEAD / HTTP/1.1\r\n"
                    f"Host: {target}\r\n"
                    f"User-Agent: PortScanner/2.0\r\n"
                    f"Accept: */*\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(probe_req)
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(1024), timeout=min(1.0, timeout))
                decoded = resp.decode("utf-8", errors="ignore").strip()
                if decoded:
                    if "HTTP/" in decoded:
                        detected_service = "http"
                        server_match = re.search(r"^Server:\s*(.+)$", decoded, re.IGNORECASE | re.MULTILINE)
                        if server_match:
                            banner = server_match.group(1).strip()
                        else:
                            first_line = decoded.splitlines()[0] if decoded.splitlines() else decoded
                            banner = first_line[:80]
                    else:
                        first_line = decoded.splitlines()[0] if decoded.splitlines() else decoded
                        banner = first_line[:80]
        except (TimeoutError, ConnectionResetError, OSError):
            pass

    # Clean and truncate banner
    cleaned_banner = None
    if banner:
        cleaned_banner = banner.replace("\r", " ").replace("\n", " ").strip()
        if len(cleaned_banner) > 80:
            cleaned_banner = cleaned_banner[:77] + "..."

    return {
        "service": detected_service,
        "banner": cleaned_banner,
    }


async def inspect_tls(target: str, port: int, timeout: float = 2.0) -> dict[str, Any] | None:
    """Inspect SSL/TLS certificate, cipher suite, TLS version, and Subject Alternative Names (SAN)."""
    # Create non-validating SSL context to inspect even self-signed certificates
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    try:
        conn = asyncio.open_connection(target, port, ssl=ssl_ctx, server_hostname=target if not is_ip(target) else None)
        _reader, writer = await asyncio.wait_for(conn, timeout=timeout)

        ssl_obj = writer.get_extra_info("ssl_object")
        tls_info: dict[str, Any] = {}

        if ssl_obj:
            tls_info["version"] = ssl_obj.version()
            cipher_info = ssl_obj.cipher()
            tls_info["cipher"] = cipher_info[0] if cipher_info else None

            # Certificate inspection: try verified context for full dictionary
            # or extract from peer certificate binary
            try:
                # With verified context
                verified_ctx = ssl.create_default_context()
                v_conn = asyncio.open_connection(
                    target, port, ssl=verified_ctx, server_hostname=target if not is_ip(target) else None
                )
                _v_reader, v_writer = await asyncio.wait_for(v_conn, timeout=timeout)
                v_ssl = v_writer.get_extra_info("ssl_object")
                cert = v_ssl.getpeercert() if v_ssl else None

                if cert:
                    tls_info["subject"] = _format_dn(cert.get("subject", ()))
                    tls_info["issuer"] = _format_dn(cert.get("issuer", ()))
                    tls_info["not_after"] = cert.get("notAfter")
                    tls_info["san"] = [
                        val for key, val in cert.get("subjectAltName", ()) if key in ("DNS", "IP Address")
                    ]

                v_writer.close()
                await v_writer.wait_closed()
            except (ssl.SSLError, OSError):
                # Self-signed or verification failed, still keep version and cipher
                tls_info["self_signed_or_unverified"] = True

        writer.close()
        await writer.wait_closed()
        return tls_info if tls_info else None

    except (TimeoutError, ConnectionRefusedError, ssl.SSLError, OSError):
        return None


def is_ip(target: str) -> bool:
    """Check if target string is an IP address."""
    try:
        socket.inet_aton(target)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, target)
        return True
    except OSError:
        return False


def _format_dn(dn_tuple) -> str:
    """Format Distinguished Name tuple from ssl.getpeercert()."""
    parts = []
    for rdn in dn_tuple:
        for key, val in rdn:
            parts.append(f"{key}={val}")
    return ", ".join(parts)
