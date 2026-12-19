traffic = [
    {"src": "192.168.1.20", "dst": "10.0.0.5", "port": 22},
    {"src": "192.168.1.20", "dst": "10.0.0.5", "port": 22},
    {"src": "192.168.1.20", "dst": "10.0.0.5", "port": 22},
    {"src": "192.168.1.20", "dst": "8.8.8.8", "port": 53},
    {"src": "192.168.1.30", "dst": "8.8.8.8", "port": 53},
    {"src": "192.168.1.20", "dst": "203.0.113.50", "port": 4444},
    {"src": "192.168.1.20", "dst": "203.0.113.50", "port": 4444},
    {"src": "192.168.1.20", "dst": "203.0.113.50", "port": 4444},
]

def analyse_traffic(traffic):
    src_IPs = dict()
    dst_ports = dict()
    for entry in traffic:
        if entry["src"] in src_IPs:
            src_IPs[entry["src"]] += 1
        else:
            src_IPs[entry["src"]] = 1
        if entry["port"] in dst_ports:
            dst_ports[entry["port"]] += 1
        else:
            dst_ports[entry["port"]] = 1
    return src_IPs, dst_ports

def generate_report(src_IPs, dst_ports):
    output = "Connections by source:\n"
    for IP in src_IPs:
        output += f"{IP}: {src_IPs[IP]}\n"
    output += "\nConnections by port:\n"
    for port in dst_ports:
        output += f"{port}: {dst_ports[port]}\n"
    output += "\nHigh activity sources:\n"
    for IP in src_IPs:
        if src_IPs[IP] > 4:
            output += str(IP) + "\n"
    output += "\nRepeated ports:\n"
    for port in dst_ports:
        if dst_ports[port] > 2:
            output += f"{port}: {dst_ports[port]}\n"
    return output

if __name__ == "__main__":
    src_IPs, dst_ports = analyse_traffic(traffic)
    print(generate_report(src_IPs, dst_ports))