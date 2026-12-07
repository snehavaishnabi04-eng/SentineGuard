"""Input and output helpers for SentinelGuard."""
import csv
import json
from pathlib import Path


REQUIRED_FIELDS = {"timestamp", "event"}


def load_events(path: str) -> list[dict]:
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = file_path.suffix.lower()

    if suffix == ".jsonl":
        events = []
        with file_path.open(encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON on line {line_no}: {exc}") from exc
    elif suffix == ".csv":
        with file_path.open(newline="", encoding="utf-8-sig") as handle:
            events = list(csv.DictReader(handle))
    else:
        raise ValueError("Input must be a .csv or .jsonl file")

    for index, event in enumerate(events, start=1):
        missing = REQUIRED_FIELDS - set(event)
        if missing:
            raise ValueError(f"Row {index} is missing fields: {', '.join(sorted(missing))}")
    return events


def write_report(alerts: list[dict], output_path: str) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump({"alert_count": len(alerts), "alerts": alerts}, handle, indent=2)
        handle.write("\n")
