from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


def export_url_list(path: Path, urls: list[str]) -> Path:
    path.write_text("\n".join(urls) + ("\n" if urls else ""), encoding="utf-8")
    return path


def export_report_csv(path: Path, records: list[dict[str, Any]]) -> Path:
    fieldnames = [
        "input_url",
        "kind",
        "is_valid",
        "classification",
        "final_url",
        "status_code",
        "latency_ms",
        "title",
        "member_count",
        "approval_required",
        "ssl_valid",
        "threat_verdict",
        "error",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for rec in records:
            writer.writerow(rec)
    return path


def export_json(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
