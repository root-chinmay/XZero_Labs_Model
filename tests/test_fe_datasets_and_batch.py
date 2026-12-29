"""Integration tests validating ingestion, batch processing, and CSV export on real datasets."""

import csv
from pathlib import Path

import pytest

from feature_extractor import FEATURE_NAMES_69, METADATA_COLUMNS, iter_dataset_records, process_csv, process_record

DATASET_TRAIN = Path(r"C:\Users\SHLOK\Downloads\Dataset.csv")
DATASET_BEN500 = Path(r"C:\Users\SHLOK\Downloads\benurls500.csv")
DATASET_BENPHISH1K = Path(r"C:\Users\SHLOK\Downloads\benandphish1k.csv")


@pytest.mark.skipif(not DATASET_BEN500.exists(), reason="benurls500.csv not present")
def test_batch_benurls500(tmp_path):
    out = tmp_path / "benurls500_features.csv"
    summary = process_csv(DATASET_BEN500, out, resolve_redirects=False, validate=True)
    assert summary.total_rows == 500
    assert summary.valid_rows == 500
    assert summary.invalid_rows == 0

    with out.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        assert tuple(header) == METADATA_COLUMNS + FEATURE_NAMES_69
        first = next(reader)
        assert first[header.index("label")] == "0"
        assert first[header.index("label_raw")] == "normal"


@pytest.mark.skipif(not DATASET_BENPHISH1K.exists(), reason="benandphish1k.csv not present")
def test_batch_benandphish1k(tmp_path):
    out = tmp_path / "benandphish1k_features.csv"
    summary = process_csv(DATASET_BENPHISH1K, out, resolve_redirects=False, validate=True)
    assert summary.total_rows == 1000
    assert summary.valid_rows == 1000
    assert summary.invalid_rows == 0


@pytest.mark.skipif(not DATASET_TRAIN.exists(), reason="Dataset.csv not present")
def test_train_dataset_sample_parity_and_validation(tmp_path):
    out = tmp_path / "dataset_sample_features.csv"
    summary = process_csv(DATASET_TRAIN, out, resolve_redirects=False, validate=True, limit=1000)
    assert summary.total_rows == 1000
    assert summary.valid_rows == 1000
    assert summary.invalid_rows == 0

    for i, rec in enumerate(iter_dataset_records(DATASET_TRAIN)):
        if i >= 200:
            break
        row = process_record(rec, resolve_redirects=False)
        f = row["features"]
        raw = rec.raw_fields
        assert f["url_length"] == int(raw["url_len"])
        assert f["num_digits"] == int(raw["digit_cnt"])
        assert f["num_dots"] == int(raw["dot_cnt"])
        assert f["num_hyphens"] == int(raw["dash_cnt"])
        assert f["num_underscores"] == int(raw["under_cnt"])
        assert f["num_slashes"] == int(raw["slash_cnt"])
        assert f["is_ip_address"] == int(raw["is_ip"])
        assert f["path_length"] == int(raw["path_len"])
        assert f["query_length"] == int(raw["query_len"])
        assert abs(f["entropy_url"] - float(raw["entropy"])) < 1e-4


def test_repo_dataset_sample_batch_and_validation(tmp_path):
    repo_dataset = Path("data/raw/dataset.csv")
    assert repo_dataset.exists()
    out = tmp_path / "repo_dataset_sample_69features.csv"
    summary = process_csv(repo_dataset, out, resolve_redirects=False, validate=True, limit=250)
    assert summary.total_rows == 250
    assert summary.valid_rows == 250
    assert summary.invalid_rows == 0

