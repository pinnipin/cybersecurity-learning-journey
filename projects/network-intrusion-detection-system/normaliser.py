from models import Record
from ipaddress import ip_address

def normalise_ip_addresses(records: list[Record]) -> None:
    for record in records:
        conn = record.connection
        conn.src_ip = str(ip_address(conn.src_ip))
        conn.dst_ip = str(ip_address(conn.dst_ip))