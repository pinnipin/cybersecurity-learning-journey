from models import NetworkConnection, ValidationIssue
from datetime import datetime, timezone, timedelta
from dataclasses import replace
import ipaddress
import math

def validate_connection(connection: NetworkConnection) -> tuple[str, list[ValidationIssue]]:
    status = "VALID"
    issues: list[ValidationIssue] = []
    if not isinstance(connection, NetworkConnection):
        return "INVALID", [ValidationIssue("connection", "ERROR", "INVALID_CONNECTION", "Connection is not a valid NetworkConnection object")]
    if not isinstance(connection.timestamp, datetime):
        issues.append(ValidationIssue("timestamp", "ERROR", "TIMESTAMP_IS_NOT_DATETIME", "Timestamp is not a valid datetime object"))
    elif datetime.utcoffset(connection.timestamp) != timedelta(0):
        issues.append(ValidationIssue("timestamp", "ERROR", "TIMESTAMP_NOT_UTC", "Timestamp is not UTC-aware"))
    if not isinstance(connection.src_ip, str):
        issues.append(ValidationIssue("src_ip", "ERROR", "SRC_IP_NOT_STR", "Source IP is not a string"))
    else:
        try:
            ipaddress.ip_address(connection.src_ip)
        except ValueError:
            issues.append(ValidationIssue("src_ip", "ERROR", "INVALID_SRC_IP", "Source IP is not a valid IP address"))
    if not isinstance(connection.dst_ip, str):
        issues.append(ValidationIssue("dst_ip", "ERROR", "DST_IP_NOT_STR", "Destination IP is not a string"))
    else:
        try:
            ipaddress.ip_address(connection.dst_ip)
        except ValueError:
            issues.append(ValidationIssue("dst_ip", "ERROR", "INVALID_DST_IP", "Destination IP is not a valid IP address"))
    if type(connection.src_port) is not int and connection.src_port is not None:
        issues.append(ValidationIssue("src_port", "ERROR", "SRC_PORT_NOT_INT", "Source port is not an integer"))
    else:
        if connection.src_port is not None:
            if not 0 <= connection.src_port <= 65535:
                issues.append(ValidationIssue("src_port", "ERROR", "SRC_PORT_OUT_OF_RANGE", "Source port is out of range"))
    if type(connection.dst_port) is not int and connection.dst_port is not None:
        issues.append(ValidationIssue("dst_port", "ERROR", "DST_PORT_NOT_INT", "Destination port is not an integer"))
    else:
        if connection.dst_port is not None:
            if not 0 <= connection.dst_port <= 65535:
                issues.append(ValidationIssue("dst_port", "ERROR", "DST_PORT_OUT_OF_RANGE", "Destination port is out of range"))
    if not isinstance(connection.protocol, str):
        issues.append(ValidationIssue("protocol", "ERROR", "PROTOCOL_NOT_STR", "Protocol is not a string"))
    elif connection.protocol not in ("TCP", "UDP", "ICMP"):
        issues.append(ValidationIssue("protocol", "ERROR", "INVALID_PROTOCOL", "Protocol is not in recognised list"))
    elif connection.protocol == "TCP":
        if connection.src_port is None:
            issues.append(ValidationIssue("src_port", "WARNING", "TCP_NO_SRC_PORT", "TCP with missing source port"))
        if connection.dst_port is None:
            issues.append(ValidationIssue("dst_port", "WARNING", "TCP_NO_DST_PORT", "TCP with missing destination port"))
        if connection.connection_state == "N/A":
            issues.append(ValidationIssue("connection_state", "WARNING", "TCP_CONN_STATE_MISSING", "TCP with connection state N/A"))
    elif connection.protocol == "UDP":
        if connection.src_port is None:
            issues.append(ValidationIssue("src_port", "WARNING", "UDP_NO_SRC_PORT", "UDP with missing source port"))
        if connection.dst_port is None:
            issues.append(ValidationIssue("dst_port", "WARNING", "UDP_NO_DST_PORT", "UDP with missing destination port"))
        if connection.connection_state in ("ESTABLISHED", "FAILED", "TIMEOUT", "UNKNOWN"):
            issues.append(ValidationIssue("connection_state", "ERROR", "TCP_CONN_STATE_IN_UDP", "UDP with a TCP connection state"))
    else:
        if connection.src_port is not None:
            issues.append(ValidationIssue("src_port", "ERROR", "ICMP_SRC_PORT", "ICMP with populated source port"))
        if connection.dst_port is not None:
            issues.append(ValidationIssue("dst_port", "ERROR", "ICMP_DST_PORT", "ICMP with populated destination port"))
        if connection.connection_state in ("ESTABLISHED", "FAILED", "TIMEOUT", "UNKNOWN"):
            issues.append(ValidationIssue("connection_state", "ERROR", "TCP_CONN_STATE_IN_ICMP", "ICMP with a TCP connection state"))
    if type(connection.packet_count) is not int:
        issues.append(ValidationIssue("packet_count", "ERROR", "PACKET_COUNT_NOT_INT", "Packet count is not an integer"))
    elif connection.packet_count < 0:
        issues.append(ValidationIssue("packet_count", "ERROR", "NEGATIVE_PACKET_COUNT", "Packet count is negative"))
    if type(connection.bytes_sent) is not int:
        issues.append(ValidationIssue("bytes_sent", "ERROR", "BYTES_SENT_NOT_INT", "Bytes sent is not an integer"))
    elif connection.bytes_sent < 0:
        issues.append(ValidationIssue("bytes_sent", "ERROR", "NEGATIVE_BYTES_SENT", "Bytes sent is negative"))
    if type(connection.bytes_received) is not int:
        issues.append(ValidationIssue("bytes_received", "ERROR", "BYTES_RECEIVED_NOT_INT", "Bytes received is not an integer"))
    elif connection.bytes_received < 0:
        issues.append(ValidationIssue("bytes_received", "ERROR", "NEGATIVE_BYTES_RECEIVED", "Bytes received is negative"))
    if type(connection.duration) is not float and type(connection.duration) is not int:
        issues.append(ValidationIssue("duration", "ERROR", "DURATION_INVALID_NUM", "Duration is not an integer or float"))
    elif not math.isfinite(connection.duration):
        issues.append(ValidationIssue("duration", "ERROR", "NON_FINITE_DURATION", "Duration is not finite"))
    elif connection.duration < 0:
        issues.append(ValidationIssue("duration", "ERROR", "NEGATIVE_DURATION", "Duration is negative"))
    if not isinstance(connection.connection_state, str):
        issues.append(ValidationIssue("connection_state", "ERROR", "CONN_STATE_NOT_STR", "Connection state is not a string"))
    elif connection.connection_state not in ("ESTABLISHED", "FAILED", "TIMEOUT", "UNKNOWN", "N/A"):
        issues.append(ValidationIssue("connection_state", "ERROR", "INVALID_CONN_STATE", "Connection state is not in recognised list"))
    for issue in issues:
        if issue.severity == "ERROR":
            status = "INVALID"
            break
        elif issue.severity == "WARNING" and status == "VALID":
            status = "WARNING"
    return status, issues

def test_validator():
    print("Individual field validation tests\n")
    test = NetworkConnection(timestamp=datetime(2026, 1, 15, 9, 0, tzinfo=timezone.utc), src_ip='192.168.1.10', dst_ip='198.51.100.10', src_port=51000, dst_port=443, protocol='TCP', packet_count=8, bytes_sent=400, bytes_received=800, duration=0.2, connection_state='ESTABLISHED')
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("Valid TCP connection test failed")
    print("Valid TCP connection test passed")
    test = replace(test, protocol='UDP', connection_state="N/A")
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("Valid UDP connection test failed")
    print("Valid UDP connection test passed")
    test = replace(test, protocol="ICMP", src_port=None, dst_port=None)
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("Valid ICMP connection test failed")
    print("Valid ICMP connection test passed")
    test = replace(test, timestamp=datetime(2026, 1, 15, 9, 0))
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Timezone-naive timestamp test failed")
    print("Timezone-naive timestamp test passed")
    test = replace(test, timestamp=datetime(2026, 1, 15, 9, 0, tzinfo=timezone.utc), src_ip='qwe', protocol="ICMP")
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Malformed Source IP test failed")
    print("Malformed Source IP test passed")
    test = replace(test, src_ip='192.168.1.10', dst_ip='21321321.1.1.1')
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Malformed Destination IP test failed")
    print("Malformed Destination IP test passed")
    test = replace(test, dst_ip='24a4:f633:1684:cb86:de84:14d5:ceec:fc59')
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("IPv6 test failed")
    print("IPv6 test passed")
    test = replace(test, src_port=0, protocol="TCP", dst_ip='198.51.100.10', dst_port=443, connection_state='ESTABLISHED')
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("Port 0 test failed")
    print("Port 0 test passed")
    test = replace(test, src_port=65535)
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("Port 65535 test failed")
    print("Port 65535 test passed")
    test = replace(test, src_port=-1)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Negative port test failed")
    print("Negative port test passed")
    test = replace(test, src_port=65536)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Port 65536 test failed")
    print("Port 65536 test passed")
    test = replace(test, src_port=51000, protocol='ARP')
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Unsupported protocol test failed")
    print("Unsupported protocol test passed")
    test = replace(test, protocol='TCP', packet_count=-1)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Negative packet count test failed")
    print("Negative packet count test passed")
    test = replace(test, packet_count=8, bytes_sent=-1)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Negative bytes sent test failed")
    print("Negative bytes sent test passed")
    test = replace(test, bytes_sent=400, bytes_received=-1)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Negative bytes received test failed")
    print("Negative bytes received test passed")
    test = replace(test, bytes_received=800, duration=0)
    status, issues = validate_connection(test)
    if status != "VALID":
        raise AssertionError("0 duration test failed")
    print("0 duration test passed")
    test = replace(test, duration=-1)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Negative duration test failed")
    print("Negative duration test passed")
    test = replace(test, duration=float('inf'))
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Positive infinite duration test failed")
    print("Positive infinite duration test passed")
    test = replace(test, duration=float('-inf'))
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Negative infinite duration test failed")
    print("Negative infinite duration test passed")
    test = replace(test, duration=float('NaN'))
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("NaN duration test failed")
    print("NaN duration test passed")
    test = replace(test, duration=0.2, connection_state='QWEIQW')
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("Unrecognised connection state test failed")
    print("Unrecognised connection state test passed")
    print("\n"*2)
    print("Cross-field tests\n")
    test = replace(test, connection_state='ESTABLISHED', src_port=None)
    status, issues = validate_connection(test)
    if status != "WARNING":
        raise AssertionError("TCP with missing source port test failed")
    print("TCP with missing source port test passed")
    test = replace(test, src_port=51000, dst_port=None)
    status, issues = validate_connection(test)
    if status != "WARNING":
        raise AssertionError("TCP with missing destination port test failed")
    print("TCP with missing destination port test passed")
    test = replace(test, src_port=None)
    status, issues = validate_connection(test)
    if status != "WARNING":
        raise AssertionError("TCP with both ports missing test failed")
    print("TCP with both ports missing test passed")
    test = replace(test, connection_state='N/A', src_port=51000, dst_port=443)
    status, issues = validate_connection(test)
    if status != "WARNING":
        raise AssertionError("TCP with N/A connection state test failed")
    print("TCP with N/A connection state test passed")
    test = replace(test, src_port=None, protocol='UDP')
    status, issues = validate_connection(test)
    if status != "WARNING":
        raise AssertionError("UDP with missing source port test failed")
    print("UDP with missing source port test passed")
    test = replace(test, src_port=51000, dst_port=None)
    status, issues = validate_connection(test)
    if status != "WARNING":
        raise AssertionError("UDP with missing destination port test failed")
    print("UDP with missing destination port test passed")
    test = replace(test, dst_port=443, connection_state='ESTABLISHED')
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("UDP with ESTABLISHED connection state test failed")
    print("UDP with ESTABLISHED connection state test passed")
    test = replace(test, src_port=51000, dst_port=None, protocol='ICMP')
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("ICMP with populated source port test failed")
    print("ICMP with populated source port test passed")
    test = replace(test, src_port=None, dst_port=443)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("ICMP with populated destination port test failed")
    print("ICMP with populated destination port test passed")
    test = replace(test, src_port=51000)
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("ICMP with both ports populated test failed")
    print("ICMP with both ports populated test passed")
    test = replace(test, src_port=None, dst_port=None, connection_state='FAILED')
    status, issues = validate_connection(test)
    if status != "INVALID":
        raise AssertionError("ICMP with FAILED connection state test failed")
    print("ICMP with FAILED connection state test passed")
    print("\n"*2)
    print("Combined validation\n")
    test = replace(test, src_port=51000, protocol='TCP', connection_state='ESTABLISHED', packet_count=-1)
    status, issues = validate_connection(test)
    if status != "INVALID" or len(issues) != 2:
        raise AssertionError("Missing TCP port and negative packet count test failed")
    print("Missing TCP port and negative packet count test passed")
    test = replace(test, packet_count=8, src_ip='1.123213213.1.1')
    status, issues = validate_connection(test)
    if status != "INVALID" or len(issues) != 2:
        raise AssertionError("Missing TCP port and invalid source IP test failed")
    print("Missing TCP port and invalid source IP test passed")
    test = replace(test, src_ip='192.168.1.10', src_port=None, connection_state="N/A")
    status, issues = validate_connection(test)
    if status != "WARNING" or len(issues) != 3:
        raise AssertionError("Two missing TCP ports and N/A connection state test failed")
    print("Two missing TCP ports and N/A connection state test passed")
    test = replace(test, src_port='Hi', dst_port=443, connection_state="ESTABLISHED", packet_count=-1)
    status, issues = validate_connection(test)
    if status != "INVALID" or len(issues) != 2:
        raise AssertionError("Invalid port type and negative packet count test failed")
    print("Invalid port type and negative packet count test passed")
    test = replace(test, src_port=51000, protocol='ARP', duration=-1, packet_count=8)
    temp = test
    status, issues = validate_connection(test)
    if status != "INVALID" or len(issues) != 2:
        raise AssertionError("Invalid protocol and negative duration test failed")
    print("Invalid protocol and negative duration test passed")
    status2, issues2 = validate_connection(test)
    if status != status2 or issues != issues2:
        raise AssertionError("Repeated validation of same object test failed")
    print("Repeated validation of same object test passed")
    if temp != test:
        raise AssertionError("Original connection after validation test failed")
    print("Original connection after validation test passed")


if __name__ == "__main__":
    test_validator()