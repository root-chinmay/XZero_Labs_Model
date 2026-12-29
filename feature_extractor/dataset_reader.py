"""Streaming CSV dataset reader supporting training and evaluation datasets."""

import csv
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

_URL_CANDIDATES: tuple[str, ...] = ("url", "uri", "link")
_LABEL_CANDIDATES: tuple[str, ...] = ("label", "result", "target", "status")

_POSITIVE_LABELS: frozenset[str] = frozenset({"1", "1.0", "malicious", "phishing", "bad", "true"})
_NEGATIVE_LABELS: frozenset[str] = frozenset({"0", "0.0", "benign", "legitimate", "good", "safe", "normal", "false"})


@dataclass(frozen=True)
class DatasetRecord:
    row_index: int
    original_url: str
    label: Optional[int]
    label_raw: str
    raw_fields: dict[str, str] = field(default_factory=dict)


def normalize_label(raw_label: Optional[str]) -> Optional[int]:
    """Normalize dataset label strings to 0 (benign) or 1 (malicious), or None if unknown."""
    if raw_label is None:
        return None
    cleaned = str(raw_label).strip().lower()
    if cleaned in _POSITIVE_LABELS:
        return 1
    if cleaned in _NEGATIVE_LABELS:
        return 0
    return None


def _detect_column(headers_lower: list[str], candidates: tuple[str, ...], fallback_idx: Optional[int]) -> Optional[int]:
    for cand in candidates:
        if cand in headers_lower:
            return headers_lower.index(cand)
    if fallback_idx is not None and fallback_idx < len(headers_lower):
        return fallback_idx
    return None


def iter_dataset_records(csv_path: str | Path) -> Iterator[DatasetRecord]:
    """Stream DatasetRecord objects from a CSV file without mutating the source file."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            return

        headers_clean = [h.strip() for h in header]
        headers_lower = [h.lower() for h in headers_clean]

        url_idx = _detect_column(headers_lower, _URL_CANDIDATES, fallback_idx=0)
        if url_idx is None:
            raise ValueError(f"Could not detect URL column in {path}: {headers_clean}")

        label_idx = _detect_column(headers_lower, _LABEL_CANDIDATES, fallback_idx=None)

        for idx, row in enumerate(reader):
            if not row or url_idx >= len(row):
                continue
            raw_url = row[url_idx]
            if not raw_url or not raw_url.strip():
                continue

            label_raw = row[label_idx].strip() if (label_idx is not None and label_idx < len(row)) else ""
            label_norm = normalize_label(label_raw) if label_raw != "" else None
            raw_fields = {
                headers_clean[i]: row[i]
                for i in range(min(len(headers_clean), len(row)))
            }
            yield DatasetRecord(
                row_index=idx,
                original_url=raw_url,
                label=label_norm,
                label_raw=label_raw,
                raw_fields=raw_fields,
            )


def load_dataset_records(csv_path: str | Path, limit: Optional[int] = None) -> list[DatasetRecord]:
    """Load dataset records into memory, optionally capped at `limit` rows."""
    records: list[DatasetRecord] = []
    for rec in iter_dataset_records(csv_path):
        records.append(rec)
        if limit is not None and len(records) >= limit:
            break
    return records
