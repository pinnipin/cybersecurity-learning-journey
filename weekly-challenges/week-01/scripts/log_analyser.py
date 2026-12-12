from datetime import datetime, timedelta
from pprint import pprint
from pathlib import Path

def parse_logs(log_file):
    with open(log_file, "r") as f:
        logs = f.readlines()
    entries = []
    for log in logs:
        try:
            timestamp, user, ip_addr, status = log.split(' | ')
            entry = dict()
            entry["timestamp"] = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
            entry["username"] = user
            entry["ip"] = ip_addr
            entry["status"] = status.strip()
            entries.append(entry)
        except ValueError:
            print("Invalid log entry detected. Proceeding with the rest of the logs")
    return entries

dir = Path(__file__).resolve().parent.parent
log_file = dir / "logs" / "auth.log"
parsed = parse_logs(log_file)

def analyse_logs(records):
    attempts = dict()
    successes = []
    for record in records:
        ip_addr = record["ip"]
        if ip_addr in attempts:
            if record["status"] == "FAILED":
                if record["username"] in attempts[ip_addr]:
                    attempts[ip_addr][record["username"]].append(record["timestamp"])
                else:
                    attempts[ip_addr][record["username"]] = [record["timestamp"]]
            else:
                successes.append((ip_addr, record["username"], record["timestamp"]))
        else:
            attempts[ip_addr] = dict()
            if record["status"] == "FAILED":
                attempts[ip_addr][record["username"]] = [record["timestamp"]]
            else:
                successes.append((ip_addr, record["username"], record["timestamp"]))
                attempts[ip_addr][record["username"]] = []
    flagged = dict()
    for ip_addr in attempts:
        flagged[ip_addr] = dict()
        logins = attempts[ip_addr]
        for login in logins:
            successful = False
            timestamps = logins[login]
            if len(timestamps) >= 5:
                fifth_failed = timestamps[4]
                for entry in successes:
                    if entry[0] == ip_addr and entry[1] == login:
                        if entry[2] >= fifth_failed:
                            successful = True
                            break
            tries = len(logins[login])
            if tries >= 5:
                flagged[ip_addr][login] = {"attempts": tries, "successful": successful}
        if not flagged[ip_addr]:
            flagged.pop(ip_addr)
    return flagged

def IP_wide_analyse(records):
    attempts = dict()
    for record in records:
        ip_addr = record["ip"]
        if ip_addr in attempts:
            if record["status"] == "FAILED":
                attempts[ip_addr] += 1
        else:
            if record["status"] == "FAILED":
                attempts[ip_addr] = 1
            else:
                attempts[ip_addr] = 0
    return attempts

def IP_wide_rolling_window_alert(records):
    attempts = dict()
    for record in records:
        ip_addr = record["ip"]
        if ip_addr in attempts:
            if record["status"] == "FAILED":
                attempts[ip_addr].append(record["timestamp"])
        else:
            if record["status"] == "FAILED":
                attempts[ip_addr] = [record["timestamp"]]
            else:
                attempts[ip_addr] = []
    for ip_addr in attempts:
        timestamps = attempts[ip_addr]
        timestamps.sort()
        for i in range(len(timestamps)):
            timestamp = timestamps[i]
            count = 1
            for j in range(i):
                test = timestamps[j]
                if timestamp and test:
                    if timedelta(seconds=0) <= (timestamp - test) <= timedelta(seconds=60):
                        count += 1
            if count >= 5:
                print(f"Alert: {ip_addr} sent at least 5 failed login attempts within a 60-second window")
                break

analysis = analyse_logs(parsed)
pprint(analysis)
print()

IP_wide = IP_wide_analyse(parsed)
pprint(IP_wide)
print()

IP_wide_rolling_window_alert(parsed)