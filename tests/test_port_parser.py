"""Unit tests for port and target parsing."""

import pytest

from port_scanner.parser import COMMON_PORTS, parse_ports, parse_targets


class TestPortParser:
    def test_single_port(self):
        assert parse_ports("80") == [80]
        assert parse_ports("443") == [443]

    def test_port_range(self):
        assert parse_ports("80-83") == [80, 81, 82, 83]
        assert parse_ports("1-5") == [1, 2, 3, 4, 5]

    def test_comma_separated_ports(self):
        assert parse_ports("80,443,8080") == [80, 443, 8080]
        assert parse_ports(" 22 , 80 , 443 ") == [22, 80, 443]

    def test_hybrid_ports(self):
        result = parse_ports("22,80,100-103,443")
        assert result == [22, 80, 100, 101, 102, 103, 443]

    def test_deduplication_and_sorting(self):
        result = parse_ports("80,80,22,443,22,80-82")
        assert result == [22, 80, 81, 82, 443]

    def test_top_presets(self):
        assert parse_ports(top="10") == COMMON_PORTS["10"]
        assert parse_ports(top="20") == COMMON_PORTS["20"]

    def test_invalid_top_preset(self):
        with pytest.raises(ValueError, match="Invalid '--top' preset"):
            parse_ports(top="999")

    def test_default_range_when_empty(self):
        default = parse_ports()
        assert len(default) == 1024
        assert default[0] == 1
        assert default[-1] == 1024

    def test_invalid_bounds_zero(self):
        with pytest.raises(ValueError, match="out of valid range"):
            parse_ports("0")

    def test_invalid_bounds_exceeded(self):
        with pytest.raises(ValueError, match="out of valid range"):
            parse_ports("65536")

    def test_reversed_range(self):
        with pytest.raises(ValueError, match="cannot exceed end port"):
            parse_ports("500-100")

    def test_malformed_input(self):
        with pytest.raises(ValueError):
            parse_ports("abc")
        with pytest.raises(ValueError):
            parse_ports("1-2-3")


class TestTargetParser:
    def test_ipv4_target(self):
        targets = parse_targets("127.0.0.1", allow_private=True)
        assert len(targets) == 1
        assert targets[0]["ip"] == "127.0.0.1"
        assert targets[0]["version"] == 4

    def test_ipv6_target(self):
        targets = parse_targets("::1", allow_private=True)
        assert len(targets) == 1
        assert targets[0]["ip"] == "::1"
        assert targets[0]["version"] == 6

    def test_cidr_subnet(self):
        targets = parse_targets("192.168.1.0/30", allow_private=True)
        # /30 has 2 usable host addresses (.1 and .2)
        assert len(targets) == 2
        ips = [t["ip"] for t in targets]
        assert "192.168.1.1" in ips
        assert "192.168.1.2" in ips

    def test_cidr_overflow(self):
        with pytest.raises(ValueError, match="exceeding max limit"):
            parse_targets("10.0.0.0/16", max_hosts=100)

    def test_private_network_restriction(self):
        with pytest.raises(ValueError, match="Private network scanning is restricted"):
            parse_targets("192.168.1.1", allow_private=False)

        with pytest.raises(ValueError, match="Private network scanning is restricted"):
            parse_targets("127.0.0.1", allow_private=False)

    def test_comma_separated_targets(self):
        targets = parse_targets("1.1.1.1, 8.8.8.8", allow_private=True)
        assert len(targets) == 2
        assert targets[0]["ip"] == "1.1.1.1"
        assert targets[1]["ip"] == "8.8.8.8"
