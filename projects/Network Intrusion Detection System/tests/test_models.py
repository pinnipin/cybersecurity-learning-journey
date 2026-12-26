from datetime import datetime, timezone

from models import NetworkConnection
from tests.runner import run_tests


def test_ordinary_tcp_connection():
    timestamp = datetime(
        2026, 12, 23, 10, 0, 0,
        tzinfo=timezone.utc,
    )

    connection = NetworkConnection(
        timestamp=timestamp,
        src_ip="192.168.1.10",
        dst_ip="203.0.113.20",
        src_port=50123,
        dst_port=443,
        protocol="TCP",
        packet_count=15,
        bytes_sent=1200,
        bytes_received=4500,
        duration=1.5,
        connection_state="ESTABLISHED",
    )

    assert isinstance(connection, NetworkConnection)
    assert connection.timestamp == timestamp
    assert connection.src_ip == "192.168.1.10"
    assert connection.dst_ip == "203.0.113.20"
    assert connection.src_port == 50123
    assert connection.dst_port == 443
    assert connection.protocol == "TCP"
    assert connection.packet_count == 15
    assert connection.bytes_sent == 1200
    assert connection.bytes_received == 4500
    assert connection.duration == 1.5
    assert connection.connection_state == "ESTABLISHED"


def test_icmp_connection():
    timestamp = datetime(
        2026, 12, 23, 10, 0, 5,
        tzinfo=timezone.utc,
    )

    connection = NetworkConnection(
        timestamp=timestamp,
        src_ip="192.168.1.11",
        dst_ip="203.0.113.21",
        src_port=None,
        dst_port=None,
        protocol="ICMP",
        packet_count=2,
        bytes_sent=64,
        bytes_received=64,
        duration=0.02,
        connection_state="N/A",
    )

    assert isinstance(connection, NetworkConnection)
    assert connection.timestamp == timestamp
    assert connection.src_ip == "192.168.1.11"
    assert connection.dst_ip == "203.0.113.21"
    assert connection.src_port is None
    assert connection.dst_port is None
    assert connection.protocol == "ICMP"
    assert connection.packet_count == 2
    assert connection.bytes_sent == 64
    assert connection.bytes_received == 64
    assert connection.duration == 0.02
    assert connection.connection_state == "N/A"


def test_incomplete_tcp_connection():
    timestamp = datetime(
        2026, 12, 23, 10, 0, 10,
        tzinfo=timezone.utc,
    )

    connection = NetworkConnection(
        timestamp=timestamp,
        src_ip="192.168.1.12",
        dst_ip="203.0.113.22",
        src_port=50124,
        dst_port=None,
        protocol="TCP",
        packet_count=3,
        bytes_sent=180,
        bytes_received=0,
        duration=2.0,
        connection_state="UNKNOWN",
    )

    assert isinstance(connection, NetworkConnection)
    assert connection.timestamp == timestamp
    assert connection.src_ip == "192.168.1.12"
    assert connection.dst_ip == "203.0.113.22"
    assert connection.src_port == 50124
    assert connection.dst_port is None
    assert connection.protocol == "TCP"
    assert connection.packet_count == 3
    assert connection.bytes_sent == 180
    assert connection.bytes_received == 0
    assert connection.duration == 2.0
    assert connection.connection_state == "UNKNOWN"


if __name__ == "__main__":
    run_tests(globals())