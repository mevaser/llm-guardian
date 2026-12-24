"""Local artifact lifecycle for one isolated UI action."""

import json
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory, NamedTemporaryFile


@contextmanager
def workspace():
    with TemporaryDirectory(prefix="guardian-") as folder:
        yield Path(folder)


def publish(path: Path, text: str) -> None:
    with NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf8") as f:
        temporary = Path(f.name)
    try:
        temporary.write_text(text, encoding="utf8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_pair(folder: Path, scan_id: str):
    data = json.loads((folder / "trajectory.json").read_text(encoding="utf8"))
    report = (folder / "scan_report.md").read_text(encoding="utf8")
    ids = [
        line.partition(": ")[2].strip(chr(96))
        for line in report.splitlines()
        if line.startswith("- Scan ID: ")
    ]
    if not isinstance(data, dict) or data.get("scan_id") != scan_id or ids != [scan_id]:
        raise ValueError("Scan output is incomplete or belongs to another run.")
    return data, report
