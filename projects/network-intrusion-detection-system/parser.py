from datetime import datetime, timezone
from models import NetworkConnection, Record, ValidationIssue
from pathlib import Path
from exceptions import CSVHeaderError
import csv

def csv_parser(file_path: str) -> list[Record]:
    with open(file_path, "r", newline="", encoding="utf-8") as f:
        RESTKEY_VALUE = "__RESTKEY__"
        RESTVAL_VALUE = "__RESTVAL__"
        reader = csv.DictReader(f, restkey=RESTKEY_VALUE, restval=RESTVAL_VALUE)
        headers = reader.fieldnames
        if not headers:
            raise CSVHeaderError("Missing headers detected")
        expected_headers = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "packet_count", "bytes_sent", "bytes_received", "duration", "connection_state"]
        if set(headers) != set(expected_headers):
            raise CSVHeaderError("Malformed headers detected")
        if len(headers) != len(expected_headers):
            raise CSVHeaderError("Wrong number of headers detected")
        row_num = 0
        records = []
        for row in reader:
            parser_issues = []
            connection = None
            row_num += 1
            record_id = Path(file_path).stem + ":" + str(row_num)
            record = Record(record_id, connection, parser_issues, None, None)
            records.append(record)
            if RESTKEY_VALUE in row:
                parser_issues.append(ValidationIssue('record', 'ERROR', 'EXTRA_COLUMNS', "Row contains extra columns"))
                continue
            elif RESTVAL_VALUE in row.values():
                parser_issues.append(ValidationIssue('record', 'ERROR', 'MISSING_COLUMNS', "Row contains missing columns"))
                continue
            try:
                timestamp = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                parser_issues.append(ValidationIssue('timestamp', 'ERROR', 'MALFORMED_TIMESTAMP', "Malformed value for timestamp"))
                continue
            timestamp = datetime.replace(timestamp, tzinfo=timezone.utc)
            src_ip = row["src_ip"]
            dst_ip = row["dst_ip"]
            src_port = row["src_port"]
            dst_port = row["dst_port"]
            protocol = row["protocol"]
            try:
                packet_count = int(row["packet_count"])
            except ValueError:
                parser_issues.append(ValidationIssue('packet_count', 'ERROR', 'MALFORMED_PACKET_COUNT', "Malformed value for packet count"))
                continue
            try:
                bytes_sent = int(row["bytes_sent"])
            except ValueError:
                parser_issues.append(ValidationIssue('bytes_sent', 'ERROR', 'MALFORMED_BYTES_SENT', "Malformed value for bytes sent"))
                continue
            try:
                bytes_received = int(row["bytes_received"])
            except ValueError:
                parser_issues.append(ValidationIssue('bytes_received', 'ERROR', 'MALFORMED_BYTES_RECEIVED', "Malformed value for bytes received"))
                continue
            try:
                duration = float(row["duration"])
            except ValueError:
                parser_issues.append(ValidationIssue('duration', 'ERROR', "MALFORMED_DURATION", "Malformed value for duration"))
                continue
            connection_state = row["connection_state"]
            if src_port == "N/A":
                src_port = None
            elif src_port == "":
                src_port = None
                parser_issues.append(ValidationIssue('src_port', 'WARNING', "MISSING_SRC_PORT", "Empty value for source port converted to None"))
            else:
                try:
                    src_port = int(src_port)
                except ValueError:
                    parser_issues.append(ValidationIssue('src_port', 'ERROR', "MALFORMED_SRC_PORT", "Malformed value for source port"))
                    continue
            if dst_port == "N/A":
                dst_port = None
            elif dst_port == "":
                dst_port = None
                parser_issues.append(ValidationIssue('dst_port', 'WARNING', 'MISSING_DST_PORT', "Empty value for destination port converted to None"))
            else:
                try:
                    dst_port = int(dst_port)
                except ValueError:
                    parser_issues.append(ValidationIssue('dst_port', 'ERROR', "MALFORMED_DST_PORT", "Malformed value for destination port"))
                    continue
            connection = NetworkConnection(timestamp, src_ip, dst_ip, src_port, dst_port, protocol, packet_count, bytes_sent, bytes_received, duration, connection_state)
            record.connection = connection
    return records

if __name__ == "__main__":
    connections = csv_parser("data/network_traffic_v1.csv")
    print(connections[0])