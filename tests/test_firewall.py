import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.chdir(os.path.join(os.path.dirname(__file__), "..", "src"))

from packet import Packet
from firewall import check_packet
from threat_intel import is_malicious_ip


def test_threat_intel_blocklist():
    assert is_malicious_ip("203.0.113.10") is True
    assert is_malicious_ip("8.8.8.8") is False


def test_malicious_ip_is_denied():
    packet = Packet("203.0.113.10", "10.0.0.5", 12345, 80, "TCP")
    assert check_packet(packet) == "DENY"


def test_unknown_traffic_default_denies():
    packet = Packet("198.51.100.7", "10.0.0.5", 12345, 59999, "TCP")
    assert check_packet(packet) == "DENY"
