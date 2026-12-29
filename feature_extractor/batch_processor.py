"""Batch CSV feature extraction processor and CLI."""

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from feature_extractor.constants import load_brand_reference
from feature_extractor.dataset_reader import DatasetRecord, iter_dataset_records
from feature_extractor.exporter import export_features_csv
from feature_extractor.extended_features import extract_all_features
from feature_extractor.redirect_resolver import resolve_redirect_chain
from feature_extractor.validator import validate_feature_row


@dataclass(frozen=True)
class BatchSummary:
    input_path: str
    output_path: str
    total_rows: int
    valid_rows: int
    invalid_rows: int
    validation_errors: tuple[str, ...]


def process_record(
    record: DatasetRecord,
    resolve_redirects: bool = False,
    brands: Optional[list[dict]] = None,
) -> dict:
    """Extract 69 features + metadata for a single DatasetRecord."""
    redirect_info = None
    if resolve_redirects:
        redirect_info = resolve_redirect_chain(record.original_url)

    extracted = extract_all_features(
        record.original_url,
        redirect_info=redirect_info,
        brands=brands,
    )
    extracted["metadata"]["label"] = record.label
    extracted["metadata"]["label_raw"] = record.label_raw
    return extracted


def process_csv(
    input_csv: str | Path,
    output_csv: str | Path,
    resolve_redirects: bool = False,
    validate: bool = True,
    limit: Optional[int] = None,
) -> BatchSummary:
    """Process an input CSV dataset and export 69-feature CSV to output_csv."""
    brands = load_brand_reference()
    processed_rows: list[dict] = []
    valid_count = 0
    invalid_count = 0
    errors: list[str] = []

    for record in iter_dataset_records(input_csv):
        if limit is not None and len(processed_rows) >= limit:
            break
        row = process_record(record, resolve_redirects=resolve_redirects, brands=brands)
        if validate:
            res = validate_feature_row(row["features"], row["metadata"])
            if res.valid:
                valid_count += 1
            else:
                invalid_count += 1
                if len(errors) < 20:
                    errors.append(f"row {record.row_index}: {'; '.join(res.errors)}")
        else:
            valid_count += 1
        processed_rows.append(row)

    export_features_csv(processed_rows, output_csv)
    return BatchSummary(
        input_path=str(input_csv),
        output_path=str(output_csv),
        total_rows=len(processed_rows),
        valid_rows=valid_count,
        invalid_rows=invalid_count,
        validation_errors=tuple(errors),
    )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="MobiURL-Guard Standalone 69-Feature Extractor")
    parser.add_argument("--input", required=True, help="Path to input CSV dataset")
    parser.add_argument("--output", required=True, help="Path to output 69-feature CSV")
    parser.add_argument("--resolve-redirects", action="store_true", help="Enable live SSRF-safe redirect resolution")
    parser.add_argument("--no-validate", action="store_true", help="Skip per-row schema validation")
    parser.add_argument("--limit", type=int, default=None, help="Optional max rows to process")
    args = parser.parse_args(argv)

    summary = process_csv(
        input_csv=args.input,
        output_csv=args.output,
        resolve_redirects=args.resolve_redirects,
        validate=not args.no_validate,
        limit=args.limit,
    )
    print(
        f"Processed {summary.total_rows} rows -> {summary.output_path} "
        f"(valid={summary.valid_rows}, invalid={summary.invalid_rows})"
    )
    return 0 if summary.invalid_rows == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
