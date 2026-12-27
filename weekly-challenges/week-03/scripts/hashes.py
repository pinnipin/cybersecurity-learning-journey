from pathlib import Path

folder = Path("snapshot")
folder.mkdir(exist_ok=False)

files = {
    "service.conf": b"log_level=INFO\nretention_days=7\n",
    "users.csv": b"username,role\nanalyst,reader\noperator,operator\n",
    "health.txt": b"status=ok\n",
    "diagnostics.txt": b"Diagnostic session completed.\n"
}

for filename, content in files.items():
    (folder / filename).write_bytes(content)