# MobiURL-Guard — Standalone 69-Feature URL Extraction Engine: Project Report

**Workspace**: `e:\PROJECTS\Feature_Extractor`  
**Reference Baseline**: `E:\PROJECTS\Phishing-URL-Detection-Model-GA` (`main` at `7d3eca4`, kept unmodified)  
**Date**: 2026-12-17  

---

## 1. Executive Summary

We designed, reconciled, implemented, and verified a **standalone Python 69-feature URL Extraction Engine** with SSRF-safe URL expansion, pre-model expiration checking (`active` vs. `expired`), batch CSV processing, schema validation, an automated `pytest` suite, and an interactive web demonstration frontend.

All 20 automated tests pass (`python -m pytest -v`), and batch extraction has been verified on `benurls500.csv` (500/500 valid), `benandphish1k.csv` (1,000/1,000 valid), and `Dataset.csv` parity samples.

---

## 2. Phase 1 Audit & 69-Feature Schema Reconciliation

Before writing code, a read-only audit of `E:\PROJECTS\Phishing-URL-Detection-Model-GA` produced two specification documents:
- [FEATURE_SPECIFICATION.md](file:///e:/PROJECTS/Feature_Extractor/reports/feature_extraction/FEATURE_SPECIFICATION.md)
- [SCHEMA_RECONCILIATION.md](file:///e:/PROJECTS/Feature_Extractor/reports/feature_extraction/SCHEMA_RECONCILIATION.md)

### Key Reconciliation Outcomes
1. **Exact 69-Feature Breakdown**:
   - **0–27 (28)**: `BASE_FEATURE_NAMES` (`FEATURE_NAMES` from `url_features.py` / `student_model.json`)
   - **28–40 (13)**: `EXTENDED_ONLY_FEATURE_NAMES` (`EXTENDED_FEATURE_NAMES[28:]`)
   - **41–53 (13)**: `ADVANCED_FEATURE_NAMES` (`extract_advanced_url_features`, excluding duplicate `is_malware_drop_composite`)
   - **54–61 (8)**: `ADDITIONAL_FEATURE_NAMES` (`has_non_ascii`, `brand_max_similarity`, `brand_in_subdomain`, `brand_in_path`, `host_num_hyphens`, `host_suspicious_keywords`, `host_digits`, `is_high_risk_paas`)
   - **62–68 (7)**: `DATASET_COMPAT_FEATURE_NAMES` (`dom_len`, `tld_len`, `letter_cnt`, `special_cnt`, `eq_cnt`, `qm_cnt`, `amp_cnt`)
2. **Duplicate Removal**: Removed `is_malware_drop_composite` (mathematically identical to `is_executable_drop` and unused by any model) and included `is_high_risk_paas` (`inference_engine.py:195`, `urlDetector.ts:751`).
3. **Deterministic URL Normalization**: Trim whitespace, prepend `http://` if `://` is missing, preserve trailing `/`, and compute all 69 features on `extraction_url` (while preserving `original_url` and `canonical_url` as separate metadata columns).
4. **Redirect-Dependent Feature Semantics**: Separated `redirect_status` (`not_attempted`, `resolved`, `failed`, `blocked_security`, `not_applicable`) and used `None` (null) instead of `0` when redirect telemetry is unavailable. When `redirect_status == "resolved"`, features are extracted from `final_url` (matching `inference_engine.py`).

---

## 3. Implemented Architecture

### Core Engine (`feature_extractor/`)
- [__init__.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/__init__.py) — Public package exports.
- [schema.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/schema.py) — `FEATURE_NAMES_69`, `METADATA_COLUMNS` (12 columns), `VALID_REDIRECT_STATUSES`, and per-feature `FEATURE_SPECS`.
- [constants.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/constants.py) — Keywords, shorteners, suspicious TLDs, abused dynamic/PaaS hosts, confusable homoglyph map, Shannon entropy, and [brand_domains.json](file:///e:/PROJECTS/Feature_Extractor/config/brand_domains.json) loader.
- [normalizer.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/normalizer.py) — `normalize_for_extraction`, `canonicalize_url_for_comparison`, `parse_url_parts`, and `extract_domain_and_tld`.
- [base_features.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/base_features.py) — 28 base features (`extract_base_features`, `extract_base_vector`).
- [extended_features.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/extended_features.py) — Full 69-feature extraction (`extract_all_features`, `extract_69_vector`), extracting from `final_url` when a redirect is resolved.
- [redirect_resolver.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/redirect_resolver.py) — SSRF-protected HTTP redirect tracer (`HEAD`/`GET`, 8 KB static `<meta refresh>` and JS `location` parsing, private/loopback/link-local/CGNAT IPv4 & IPv6 blocking, `max_hops=8`).
- [url_status.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/url_status.py) — `requests`-based URL expander (`allow_redirects=False`, zero browser/JS execution) and pre-model expiration gate (`expand_and_check_url`, `gate_url_before_model`) outputting `"expired"` when `404`/`410`/`451`, DNS/connection failures, or soft-404 expired messages are detected.
- [dataset_reader.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/dataset_reader.py) — Streaming CSV reader with case-insensitive `url`/`URL` and label normalization (`0`/`normal` → `0`, `1`/`phishing` → `1`).
- [validator.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/validator.py) — Row-level schema, ordering, dtype, `NaN`/`Inf`, range, and `redirect_status` validator.
- [exporter.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/exporter.py) & [batch_processor.py](file:///e:/PROJECTS/Feature_Extractor/feature_extractor/batch_processor.py) — CSV exporter and CLI (`python -m feature_extractor.batch_processor`).

### Scripts & Demo Frontend
- [shlok_url_expansion_and_expiry.py](file:///e:/PROJECTS/Feature_Extractor/scripts/shlok_url_expansion_and_expiry.py) — Standalone submission script demonstrating URL expansion + pre-model `active`/`expired` gating and exporting [shlok_test_samples.csv](file:///e:/PROJECTS/Feature_Extractor/reports/shlok_test_samples.csv).
- [server.py](file:///e:/PROJECTS/Feature_Extractor/demo/server.py) & [index.html](file:///e:/PROJECTS/Feature_Extractor/demo/index.html) — Zero-dependency Python HTTP server and interactive web UI (`Single URL Inspector` + `Batch CSV Demo` with file upload, concurrent redirect resolution, loading states, and 69-feature CSV download).

---

## 4. Verification & Test Results

### Automated Test Suite (`20 passed in 4.66s`)
- [test_schema_and_normalizer.py](file:///e:/PROJECTS/Feature_Extractor/tests/test_schema_and_normalizer.py) — 4 tests (69-feature count/uniqueness, normalization, canonicalization, domain/TLD split).
- [test_features.py](file:///e:/PROJECTS/Feature_Extractor/tests/test_features.py) — 3 tests (`Dataset.csv` sample parity, schemeless URLs, brand/PaaS/homoglyph/executable-drop signals).
- [test_redirect_and_security.py](file:///e:/PROJECTS/Feature_Extractor/tests/test_redirect_and_security.py) — 4 tests (SSRF IP blocking, bad scheme blocking, embedded redirect decoding, 5-state redirect null-vs-zero semantics & `final_url` extraction).
- [test_datasets_and_batch.py](file:///e:/PROJECTS/Feature_Extractor/tests/test_datasets_and_batch.py) — 3 tests (`benurls500.csv`, `benandphish1k.csv`, and `Dataset.csv` parity/validation).
- [test_demo_server.py](file:///e:/PROJECTS/Feature_Extractor/tests/test_demo_server.py) — 2 tests (demo single-URL and batch CSV helpers).
- [test_url_status.py](file:///e:/PROJECTS/Feature_Extractor/tests/test_url_status.py) — 4 tests (active expansion, `404`/`410` expiry, soft-404 expiry, SSRF pre-request blocking).

### Batch CLI & Sample Outputs
- `benurls500.csv` → [benurls500_69features.csv](file:///e:/PROJECTS/Feature_Extractor/data/processed/benurls500_69features.csv): `500` rows (`valid=500, invalid=0`).
- `benandphish1k.csv` → [benandphish1k_69features.csv](file:///e:/PROJECTS/Feature_Extractor/data/processed/benandphish1k_69features.csv): `1000` rows (`valid=1000, invalid=0`).
- `shlok_url_expansion_and_expiry.py` → [shlok_test_samples.csv](file:///e:/PROJECTS/Feature_Extractor/reports/shlok_test_samples.csv): `7` test URLs demonstrating `active` redirect expansion (`https://httpbin.org/redirect-to?...` → `https://example.com/`), `expired` (`404`, `410`, `.invalid` NXDOMAIN), and SSRF/security gating.

---

## 5. Quick-Start Commands

```powershell
# 1. Run all automated tests
python -m pytest -v

# 2. Run batch CSV extraction via CLI
python -m feature_extractor.batch_processor --input "C:\Users\SHLOK\Downloads\benandphish1k.csv" --output "data\processed\benandphish1k_69features.csv"

# 3. Run Shlok's URL expansion + expiry pre-model gate script
python scripts/shlok_url_expansion_and_expiry.py

# 4. Launch the interactive web demo (http://127.0.0.1:8765)
python -m demo.server --host 127.0.0.1 --port 8765
```
