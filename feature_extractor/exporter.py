"""CSV exporter for extracted 69-feature vectors and separated metadata."""

import csv
from pathlib import Path
from typing import Iterable

from feature_extractor.schema import FEATURE_NAMES_69, METADATA_COLUMNS

OUTPUT_COLUMNS: tuple[str, ...] = METADATA_COLUMNS + FEATURE_NAMES_69


def _serialize_cell(val) -> str:
    if val is None:
        return ""
    return str(val)


def export_features_csv(rows: Iterable[dict], output_path: str | Path) -> int:
    """
    Write extracted feature+metadata rows to a CSV file.
    Each item in `rows` must have keys `features` and `metadata`.
    Returns the number of written data rows.
    """
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    count = 0
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(OUTPUT_COLUMNS)
        for item in rows:
            meta = item["metadata"]
            feats = item["features"]
            row = [_serialize_cell(meta.get(col)) for col in METADATA_COLUMNS] + [
                _serialize_cell(feats.get(col)) for col in FEATURE_NAMES_69
            ]
            writer.writerow(row)
            count += 1
    return count
