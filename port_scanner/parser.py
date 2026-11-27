"""Port and target parsing with strict validation, IPv6, and CIDR support."""

import ipaddress
import socket
from typing import Any

# Top common ports curated from Nmap top services
COMMON_PORTS: dict[str, list[int]] = {
    "10": [21, 22, 23, 25, 80, 110, 139, 443, 445, 3389],
    "20": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443],
    "50": [
        20,
        21,
        22,
        23,
        25,
        53,
        67,
        68,
        69,
        80,
        110,
        119,
        123,
        135,
        137,
        138,
        139,
        143,
        161,
        162,
        389,
        443,
        445,
        465,
        514,
        587,
        636,
        993,
        995,
        1080,
        1433,
        1521,
        1723,
        2049,
        3306,
        3389,
        5060,
        5432,
        5900,
        5985,
        6379,
        8000,
        8080,
        8443,
        8888,
        9000,
        9090,
        9200,
        27017,
        27018,
    ],
    "100": [
        7,
        9,
        13,
        21,
        22,
        23,
        25,
        26,
        37,
        53,
        79,
        80,
        81,
        88,
        106,
        110,
        111,
        113,
        119,
        135,
        139,
        143,
        144,
        179,
        199,
        389,
        427,
        443,
        444,
        445,
        465,
        513,
        514,
        515,
        543,
        544,
        548,
        554,
        587,
        631,
        636,
        873,
        990,
        993,
        995,
        1025,
        1026,
        1027,
        1028,
        1029,
        1110,
        1433,
        1720,
        1723,
        1755,
        1900,
        2000,
        2001,
        2049,
        2121,
        2717,
        3000,
        3128,
        3306,
        3389,
        3986,
        4899,
        5000,
        5009,
        5051,
        5060,
        5101,
        5190,
        5357,
        5432,
        5631,
        5666,
        5800,
        5900,
        6000,
        6001,
        6646,
        7070,
        8000,
        8008,
        8080,
        8081,
        8443,
        8888,
        9000,
        9090,
        9100,
        9200,
        9999,
        10000,
        32768,
        49152,
        49153,
        49154,
    ],
}


def parse_ports(port_arg: str | None = None, top: str | None = None) -> list[int]:
    """Parse port input supporting single ports, ranges, comma-separated lists, and hybrid inputs.

    Examples:
        - "80" -> [80]
        - "1-5" -> [1, 2, 3, 4, 5]
        - "80,443,8080" -> [80, 443, 8080]
        - "22,80,100-103" -> [22, 80, 100, 101, 102, 103]

    Raises:
        ValueError: If port values are out of bounds (1-65535), range is reversed, or format is invalid.
    """
    if top:
        top_str = str(top).strip()
        if top_str not in COMMON_PORTS:
            valid_opts = ", ".join(COMMON_PORTS.keys())
            raise ValueError(f"Invalid '--top' preset: '{top}'. Allowed options are: {valid_opts}.")
        return list(COMMON_PORTS[top_str])

    if not port_arg or not port_arg.strip():
        # Default standard range: 1 to 1024
        return list(range(1, 1025))

    ports_set = set()
    raw_tokens = [t.strip() for t in port_arg.split(",") if t.strip()]

    if not raw_tokens:
        raise ValueError("Port specification string is empty or invalid.")

    for token in raw_tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2:
                raise ValueError(f"Invalid port range format: '{token}'. Expected 'start-end' (e.g. '1-1000').")

            try:
                start = int(parts[0].strip())
                end = int(parts[1].strip())
            except ValueError:
                raise ValueError(f"Port range boundaries must be integers: '{token}'.")

            if not (1 <= start <= 65535):
                raise ValueError(f"Start port {start} is out of valid range (1-65535).")
            if not (1 <= end <= 65535):
                raise ValueError(f"End port {end} is out of valid range (1-65535).")
            if start > end:
                raise ValueError(f"Invalid port range '{token}': start port {start} cannot exceed end port {end}.")

            ports_set.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError:
                raise ValueError(f"Invalid port number: '{token}'. Must be an integer between 1 and 65535.")

            if not (1 <= port <= 65535):
                raise ValueError(f"Port {port} is out of valid range (1-65535).")

            ports_set.add(port)

    return sorted(ports_set)


def resolve_host(hostname: str) -> list[dict[str, Any]]:
    """Resolve a hostname or IP to socket address info (supporting both IPv4 and IPv6)."""
    results = []
    seen_ips = set()
    try:
        addr_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in addr_info:
            ip = sockaddr[0]
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            version = 6 if family == socket.AF_INET6 else 4
            results.append({"raw": hostname, "ip": ip, "version": version, "family": family})
    except socket.gaierror as e:
        raise ValueError(f"Failed to resolve host '{hostname}': {e.strerror}")

    if not results:
        raise ValueError(f"Could not resolve any network address for '{hostname}'.")
    return results


def parse_targets(target_arg: str, allow_private: bool = True, max_hosts: int = 256) -> list[dict[str, Any]]:
    """Parse target string supporting hostnames, IPv4, IPv6, comma-separated lists, and CIDR subnets.

    Args:
        target_arg: Target string (e.g. 'scanme.nmap.org', '192.168.1.1', '::1', '192.168.1.0/28')
        allow_private: If False, raises ValueError when targets are private/loopback/link-local addresses
        max_hosts: Maximum allowed host addresses in a CIDR sweep

    Returns:
        List of target dictionaries: [{"raw": ..., "ip": ..., "version": 4|6, "family": ...}]
    """
    if not target_arg or not target_arg.strip():
        raise ValueError("Target host or IP address is required.")

    targets_list: list[dict[str, Any]] = []
    tokens = [t.strip() for t in target_arg.split(",") if t.strip()]

    for token in tokens:
        # Check if CIDR notation is present
        if "/" in token:
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid CIDR subnet '{token}': {e}")

            num_hosts = network.num_addresses
            if num_hosts > max_hosts:
                raise ValueError(
                    f"Subnet '{token}' contains {num_hosts} addresses, exceeding max limit of {max_hosts}."
                )

            # For /31 or /32 or single host networks
            hosts = (
                list(network.hosts())
                if network.prefixlen < (128 if network.version == 6 else 32)
                else [network.network_address]
            )
            if not hosts:
                hosts = [network.network_address]

            for host in hosts:
                ip_str = str(host)
                if not allow_private and (
                    host.is_private or host.is_loopback or host.is_link_local or host.is_reserved
                ):
                    raise ValueError(
                        f"Target '{ip_str}' is a private/loopback address. Private network scanning is restricted."
                    )
                family = socket.AF_INET6 if network.version == 6 else socket.AF_INET
                targets_list.append({"raw": token, "ip": ip_str, "version": network.version, "family": family})
        else:
            # Check if direct IP address
            try:
                ip_obj = ipaddress.ip_address(token)
                if not allow_private and (
                    ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved
                ):
                    raise ValueError(
                        f"Target '{token}' is a private/loopback address. Private network scanning is restricted."
                    )
                family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
                targets_list.append({"raw": token, "ip": str(ip_obj), "version": ip_obj.version, "family": family})
            except ValueError:
                # Hostname - resolve via DNS
                resolved = resolve_host(token)
                for item in resolved:
                    ip_obj = ipaddress.ip_address(item["ip"])
                    if not allow_private and (
                        ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved
                    ):
                        raise ValueError(
                            f"Target '{token}' is a private/loopback address. Private network scanning is restricted."
                        )
                targets_list.extend(resolved)

    # Deduplicate by resolved IP
    unique_targets = []
    seen = set()
    for t in targets_list:
        if t["ip"] not in seen:
            seen.add(t["ip"])
            unique_targets.append(t)

    return unique_targets
