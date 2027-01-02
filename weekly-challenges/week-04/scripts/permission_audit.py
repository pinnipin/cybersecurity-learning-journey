users = {
    "alice": ["analysts"],
    "bob": ["operations"],
    "charlie": ["visitors"],
    "admin": ["operations"],
    "svc": ["analysts"]
}

files = [
    {
        "name": "auth.log",
        "owner": "svc",
        "group": "analysts",
        "permissions": "rw-r-----"
    },
    {
        "name": "policy.conf",
        "owner": "admin",
        "group": "operations",
        "permissions": "rw-rw-r--"
    },
    {
        "name": "report.txt",
        "owner": "alice",
        "group": "analysts",
        "permissions": "r--rw----"
    },
    {
        "name": "backup.sh",
        "owner": "admin",
        "group": "operations",
        "permissions": "rwxr-x---"
    }
]

policy = {
    "auth.log": {
        "svc": "r-x",
        "alice": "r--",
    },
    "policy.conf": {
        "admin": "rw-",
        "bob": "r--"
    },
    "report.txt": {
        "alice": "rw-",
        "svc": "r--"
    },
    "backup.sh": {
        "admin": "rwx",
        "bob": "r-x"
    }
}

def symbolic_to_octal(symbolic):
    output = ""
    for permission in [symbolic[i:i+3] for i in range(0, len(symbolic), 3)]:
        octal = 0
        if "r" in permission.lower():
            octal += 4
        if "w" in permission.lower():
            octal += 2
        if "x" in permission.lower():
            octal += 1
        output += str(octal)
    return output

def octal_to_symbolic(octal):
    output = ""
    for digit in octal:
        permission = ""
        bits = f"{int(digit, 8):03b}"
        if bits[0] == "1":
            permission += "r"
        else:
            permission += "-"
        if bits[1] == "1":
            permission += "w"
        else:
            permission += "-"
        if bits[2] == "1":
            permission += "x"
        else:
            permission += "-"
        output += permission
    return output

def audit(users, files, policy):
    findings = dict()
    for user, groups in users.items():
        findings[user] = dict()
        finding = findings[user]
        groups = set(groups)
        for file in files:
            filename = file["name"]
            file_policy = policy[filename]
            actual_permissions = file["permissions"]
            if user == file["owner"]:
                permission = actual_permissions[:3]
            elif file["group"] in groups:
                permission = actual_permissions[3:6]
            else:
                permission = actual_permissions[6:]
            if user in file_policy:
                expected_permissions = file_policy[user]
            else:
                expected_permissions = "---"
            if permission == expected_permissions:
                finding[filename] = ("COMPLIANT", None, None, permission, expected_permissions)
                continue
            missing = []
            excessive = []
            for p in ("r", "w", "x"):
                if p in permission and p not in expected_permissions:
                    excessive.append(p)
                elif p in expected_permissions and p not in permission:
                    missing.append(p)
            if missing and excessive:
                finding[filename] = ("MIXED", missing, excessive, permission, expected_permissions)
                continue
            if excessive:
                finding[filename] = ("EXCESSIVE", None, excessive, permission, expected_permissions)
                continue
            finding[filename] = ("INSUFFICIENT", missing, None, permission, expected_permissions)
    return findings

def generate_report(findings):
    mapping = {"r": "Read", "w": "Write", "x": "Execute"}
    counts = {"COMPLIANT": 0, "EXCESSIVE": 0, "INSUFFICIENT": 0, "MIXED": 0}
    lines = []
    lines.append("PERMISSION AUDIT REPORT")
    lines.append("")
    for user, finding in findings.items():
        for filename, details in finding.items():
            counts[details[0]] += 1
            lines.append(f"File: {filename}")
            lines.append(f"User: {user}")
            lines.append(f"Actual permissions: {details[3]}")
            lines.append(f"Approved permissions: {details[4]}")
            lines.append(f"Classification: {details[0]}")
            if details[1]:
                lines.append(f"User lacks {', '.join(mapping[permission] for permission in details[1])} permissions")
            if details[2]:
                lines.append(f"{', '.join(mapping[permission] for permission in details[2])} access exceeds approved permissions")
            lines.append("")
    lines.append("")
    lines.append("AGGREGATE SUMMARY")
    lines.append(f"Compliant permissions: {counts['COMPLIANT']}")
    lines.append(f"Excessive permissions: {counts['EXCESSIVE']}")
    lines.append(f"Insufficient permissions: {counts['INSUFFICIENT']}")
    lines.append(f"Mixed permissions: {counts['MIXED']}")
    return "\n".join(lines)

if __name__ == "__main__":
    findings = audit(users, files, policy)
    print(generate_report(findings))