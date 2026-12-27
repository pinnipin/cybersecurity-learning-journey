from hashlib import sha256
from pathlib import Path
from collections import defaultdict
import json

def check_hashes(json_path, target_dir):
    current_dir = Path.cwd()
    json_path = current_dir / json_path
    with open(json_path, "r", encoding="utf-8") as f:
        hashes = json.load(f)

    output = dict()
    snapshot_path = current_dir / target_dir
    for file in snapshot_path.iterdir():
        if file.is_dir():
            continue
        name = file.name
        if name not in hashes:
            output[name] = ("NEW", f"File {name} exists but is not in the baseline")
            continue
        hasher = sha256()
        with open(file, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
            if hasher.hexdigest() == hashes[name]:
                output[name] = ("UNCHANGED", f"Current hash for file {name} matches baseline")
            else:
                output[name] = ("MODIFIED", f"Current hash for file {name} differs from baseline")
    for file in hashes:
        if file not in output:
            output[file] = ("MISSING", f"Expected file {file} no longer exists")
    return output

def generate_report(findings):
    counts = defaultdict(int)
    output = ""
    for finding in findings:
        counts[findings[finding][0]] += 1
        output += f"Filename: {finding}\n"
        output += f"Classification: {findings[finding][0]}\n"
        output += f"Summary: {findings[finding][1]}\n\n"
    output += "Summary:\n"
    output += f"Unchanged: {counts['UNCHANGED']}\n"
    output += f"Modified: {counts['MODIFIED']}\n"
    output += f"Missing: {counts['MISSING']}\n"
    output += f"New: {counts['NEW']}\n"
    discrepancies = counts['MODIFIED'] + counts['MISSING'] + counts['NEW']
    output += f"{discrepancies if discrepancies > 0 else 'No'} discrepancies require assessment. No malicious activity has been confirmed."
    return output

if __name__ == "__main__":
    findings = check_hashes("scripts/baseline.json", "snapshot")
    report = generate_report(findings)
    print(report)