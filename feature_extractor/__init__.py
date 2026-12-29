"""Standalone Python 69-Feature URL Extraction Engine for MobiURL-Guard."""

from feature_extractor.base_features import extract_base_features, extract_base_vector
from feature_extractor.batch_processor import BatchSummary, process_csv, process_record
from feature_extractor.dataset_reader import DatasetRecord, iter_dataset_records, load_dataset_records
from feature_extractor.exporter import OUTPUT_COLUMNS, export_features_csv
from feature_extractor.extended_features import extract_69_vector, extract_all_features
from feature_extractor.normalizer import canonicalize_url_for_comparison, normalize_for_extraction
from feature_extractor.redirect_resolver import resolve_redirect_chain
from feature_extractor.schema import BASE_FEATURE_NAMES, FEATURE_NAMES_69, METADATA_COLUMNS
from feature_extractor.url_status import URLStatusResult, expand_and_check_url, gate_url_before_model
from feature_extractor.validator import ValidationResult, validate_feature_row

__all__ = [
    "BASE_FEATURE_NAMES",
    "BatchSummary",
    "DatasetRecord",
    "FEATURE_NAMES_69",
    "METADATA_COLUMNS",
    "OUTPUT_COLUMNS",
    "URLStatusResult",
    "ValidationResult",
    "canonicalize_url_for_comparison",
    "expand_and_check_url",
    "export_features_csv",
    "extract_69_vector",
    "extract_all_features",
    "extract_base_features",
    "extract_base_vector",
    "gate_url_before_model",
    "iter_dataset_records",
    "load_dataset_records",
    "normalize_for_extraction",
    "process_csv",
    "process_record",
    "resolve_redirect_chain",
    "validate_feature_row",
]
