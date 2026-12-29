# MobiURL-Guard — Feature Extraction Engine Specification (Phase 1 Audit)

**Baseline Repository**: `E:\PROJECTS\Phishing-URL-Detection-Model-GA` (`main` at `7d3eca4`)  
**Target Workspace**: `e:\PROJECTS\Feature_Extractor`  
**Status**: Phase 1 Read-Only Audit Complete — Awaiting Schema Approval

---

## Executive Summary & Critical Reconciliation

An audit of the MobiURL-Guard codebase and datasets reveals a critical naming and counting discrepancy that must be reconciled before implementation:

1. **28-Feature Base Vector (`FEATURE_NAMES`)**: Defined identically in `src/features/url_features.py`, `models/exported/student_model.json`, and `src/engine/urlDetector.ts` (`predictStudentTreeProb`).
2. **41-Feature Extended Vector (`EXTENDED_FEATURE_NAMES`)**: Defined in `src/features/url_features.py` and used in `scripts/train_stacking.py`. **Crucially, `EXTENDED_FEATURE_NAMES` is 41 features *total* (28 base features + 13 additional features), NOT 41 additional features.**
3. **Additional Implemented Features in Codebase**: `extract_advanced_url_features()`, `extract_unicode_features()`, `extract_brand_impersonation_features()`, `extract_url_feature_dict()["_meta"]`, and the 24-column `Dataset.csv` contain additional implemented features beyond the 41 in `EXTENDED_FEATURE_NAMES`.
4. **Reconciling the 69-Feature Target**: Combining `FEATURE_NAMES` (28) + `EXTENDED_FEATURE_NAMES[28:]` (13) + `extract_advanced_url_features` excluding duplicate `is_malware_drop_composite` (13) + 8 additional implemented codebase features (`has_non_ascii`, `brand_max_similarity`, `brand_in_subdomain`, `brand_in_path`, `host_num_hyphens`, `host_suspicious_keywords`, `host_digits`, `is_high_risk_paas`) + 7 `Dataset.csv` numeric columns (`dom_len`, `tld_len`, `letter_cnt`, `special_cnt`, `eq_cnt`, `qm_cnt`, `amp_cnt`) yields **69** unique, implemented numeric features (see [SCHEMA_RECONCILIATION.md](file:///e:/PROJECTS/Feature_Extractor/reports/feature_extraction/SCHEMA_RECONCILIATION.md)).

---

## 1. Exact 28-Feature Base Specification

Defined in `src/features/url_features.py` (`FEATURE_NAMES`), `models/exported/student_model.json` (`feature_names`), and `src/engine/urlDetector.ts` (`predictStudentTreeProb`, `vec` array).

| # | Feature Name | Type | Calculation Logic | Source |
|---:|---|---|---|---|
| 0 | `url_length` | `int` | `len(clean_url)` after `.strip()` | `url_features.py:59` |
| 1 | `hostname_length` | `int` | `len(hostname)` where `hostname = (parsed.hostname or "").lower()` | `url_features.py:60` |
| 2 | `path_length` | `int` | `len(parsed.path or "")` | `url_features.py:61` |
| 3 | `query_length` | `int` | `len(parsed.query or "")` (excludes leading `?`) | `url_features.py:62` |
| 4 | `num_dots` | `int` | `clean_url.count(".")` | `url_features.py:64` |
| 5 | `num_hyphens` | `int` | `clean_url.count("-")` | `url_features.py:65` |
| 6 | `num_underscores` | `int` | `clean_url.count("_")` | `url_features.py:66` |
| 7 | `num_slashes` | `int` | `clean_url.count("/")` | `url_features.py:67` |
| 8 | `num_digits` | `int` | `sum(c.isdigit() for c in clean_url)` | `url_features.py:68` |
| 9 | `num_special_chars` | `int` | Count of chars `c` in `clean_url` where `not c.isalnum()` and `c not in {":","/",".","-","_","?","=","&"}` | `url_features.py:69` |
| 10 | `num_suspicious_keywords` | `int` | Count of `SUSPICIOUS_KEYWORDS` (47 terms) present as substrings in `clean_url.lower()` | `url_features.py:72` |
| 11 | `num_subdomains` | `int` | `max(0, len(hostname.split(".")) - 2)` if `len(labels) >= 2` else `0` | `domain_features.py:63-64` |
| 12 | `num_params` | `int` | `len(query.split("&")) if query else 0` | `url_features.py:73` |
| 13 | `num_percent_symbols` | `int` | `clean_url.count("%")` | `url_features.py:74` |
| 14 | `has_at_symbol` | `int` (`0\|1`) | `1 if "@" in clean_url else 0` | `url_features.py:75` |
| 15 | `has_equal_symbol` | `int` (`0\|1`) | `1 if "=" in clean_url else 0` | `url_features.py:76` |
| 16 | `is_ip_address` | `int` (`0\|1`) | `1` if `ipaddress.ip_address(hostname)` (or `hostname.split(":")[0]`) succeeds, else `0` | `domain_features.py:35-49` |
| 17 | `is_known_shortener` | `int` (`0\|1`) | `1 if hostname in KNOWN_SHORTENERS else 0` (52 domains) | `domain_features.py:60` |
| 18 | `is_suspicious_tld` | `int` (`0\|1`) | `1 if tld in SUSPICIOUS_TLDS else 0` (39 TLDs; `tld = labels[-1]`) | `domain_features.py:67-68` |
| 19 | `has_embedded_domain_in_path` | `int` (`0\|1`) | `1` if any of `{".com",".net",".org",".xyz",".top"}` in `parsed.path.lower()` | `domain_features.py:72` |
| 20 | `entropy_url` | `float` | `round(shannon_entropy(clean_url), 4)` | `entropy_features.py:5-21` |
| 21 | `entropy_hostname` | `float` | `round(shannon_entropy(hostname), 4)` | `entropy_features.py:22` |
| 22 | `entropy_path` | `float` | `round(shannon_entropy(path), 4)` | `entropy_features.py:23` |
| 23 | `entropy_query` | `float` | `round(shannon_entropy(query), 4)` | `entropy_features.py:24` |
| 24 | `is_punycode` | `int` (`0\|1`) | `1 if "xn--" in hostname.lower() else 0` | `unicode_features.py:12-14` |
| 25 | `is_mixed_script` | `int` (`0\|1`) | `1` if >1 script among `{LATIN, CYRILLIC, GREEK, ARABIC, HEBREW, DEVANAGARI}` in `hostname` | `unicode_features.py:16-40` |
| 26 | `homoglyph_count` | `int` | Count of chars in `hostname` present in `CONFUSABLE_MAP` (41 entries in Python) | `unicode_features.py:42-50` |
| 27 | `brand_impersonation_flag` | `int` (`0\|1`) | `1` if non-official domain matches brand alias via substring, leetspeak, or `SequenceMatcher >= 0.85` (len >= 4) in core/subdomain | `brand_detection.py:53-138` |

---

## 2. Exact 41-Feature Extended Specification (`EXTENDED_FEATURE_NAMES`)

Defined in `src/features/url_features.py` (`EXTENDED_FEATURE_NAMES`, lines 135–149) and extracted by `extract_extended_url_vector()` (lines 152–177) for `scripts/train_stacking.py`. It consists of **indices 0–27 (`FEATURE_NAMES`) plus 13 additional features (indices 28–40)**:

| # | Feature Name | Type | Calculation Logic | Source |
|---:|---|---|---|---|
| 28 | `is_https` | `float` (`0.0\|1.0`) | `1.0 if clean_url.lower().startswith("https://") else 0.0` | `url_features.py:161` |
| 29 | `has_www_prefix` | `float` (`0.0\|1.0`) | `1.0 if "://www." in clean_url.lower() else 0.0` | `url_features.py:162` |
| 30 | `letter_ratio` | `float` | `sum(c.isalpha() for c in clean_url) / max(len(clean_url), 1)` | `url_features.py:158,166` |
| 31 | `digit_ratio` | `float` | `sum(c.isdigit() for c in clean_url) / max(len(clean_url), 1)` | `url_features.py:159,167` |
| 32 | `special_char_ratio` | `float` | `(ulen - letter_cnt - digit_cnt) / ulen` (all non-alnum chars) | `url_features.py:160,168` |
| 33 | `max_path_token_entropy` | `float` | `max(calculate_shannon_entropy(seg) for seg in path.split("/") if seg)` or `0.0` | `url_features.py:200-202` |
| 34 | `has_encoded_payload` | `float` (`0.0\|1.0`) | Hex (`[0-9a-f]{24,}`) or Base64 (`eyJ...`, `aHR0c...`, `[A-Za-z0-9+/]{28,}={1,2}`) in `path?query` | `url_features.py:206-209` |
| 35 | `consonant_cluster_anomaly` | `float` (`0.0\|1.0`) | `>=5` consecutive consonants in `core_domain` alpha chars OR (`len(alpha) >= 8` and `vowel_ratio < 0.15`) | `url_features.py:212-218` |
| 36 | `max_consecutive_digits` | `float` (`int`) | `max((len(run) for run in re.findall(r"\d+", clean_url)), default=0)` | `url_features.py:221-222` |
| 37 | `has_double_extension_or_script` | `float` (`0.0\|1.0`) | Regex `\.(com\|net\|org\|pdf\|doc\|docx)\.(php\|html\|htm\|exe\|apk\|zip\|js)\b\|/(login\|signin\|verify\|auth)\.(php\|asp\|aspx\|jsp)\b` | `url_features.py:230-233` |
| 38 | `is_executable_drop` | `float` (`0.0\|1.0`) | Regex `\.(exe\|scr\|bin\|msi\|apk\|bat\|cmd\|vbs\|vbe\|dll\|iso\|hta\|elf\|sh\|pif\|dmg\|pkg)(\?\|$)` on `path.lower()` | `url_features.py:236-239` |
| 39 | `char_ngram_phishing_score` | `float` | `round(min(1.0, hits * 0.25), 4)` across 20 `PHISHING_NGRAM_TOKENS` in `url_lower` | `url_features.py:261-262` |
| 40 | `vowel_ratio` | `float` | `vowels / len(alpha_chars)` in `core_domain` (`0.4` if `alpha_chars` empty), rounded to 4 decimals | `url_features.py:216-217,293` |

---

## 3. Mapping of the 24 Supplied Dataset Features

Inspected datasets:
- `C:\Users\SHLOK\Downloads\Dataset.csv`: 116,600 rows × 26 columns (`url`, 24 features, `label`; 100,000 `0` / 16,600 `1`).
- `E:\PROJECTS\Phishing-URL-Detection-Model-GA\data\raw\dataset.csv`: 349,195 rows × 26 columns (same schema; 232,979 `0` / 116,216 `1`).
- `C:\Users\SHLOK\Downloads\benurls500.csv`: 500 rows × 2 columns (`URL`, `label`; 500 `'normal'`, schemeless URLs).
- `C:\Users\SHLOK\Downloads\benandphish1k.csv`: 1,000 rows × 2 columns (`url`, `label`; 500 `'phishing'`, 500 `'normal'`, schemeless URLs).

| # | Dataset Column | Sample (`https://www.rmit.edu.au/`) | Maps to 28 Base Feature? | Compatibility / Notes |
|---:|---|---|---|---|
| 1 | `url_len` | `24` | `url_length` (#0) | **Exact match** on raw URL. |
| 2 | `dom` | `rmit.edu.au` (str) | None (metadata) | String registered domain (`www.` stripped). |
| 3 | `dom_len` | `11` | None (`!= hostname_length`) | Excludes subdomains (`www.`). |
| 4 | `is_ip` | `0` | `is_ip_address` (#16) | **Compatible** (`0\|1`). |
| 5 | `tld` | `edu.au` (str) | None (metadata `_meta.tld`) | String public suffix (multi-part TLD). |
| 6 | `tld_len` | `6` | None | Length of `tld`. |
| 7 | `subdom_cnt` | `1` | `num_subdomains` (#11) | **Semantic mismatch**: CSV uses public-suffix split; Python/TS use `len(labels) - 2`. |
| 8 | `letter_cnt` | `17` | None (in `EXTENDED` via `letter_ratio`) | Raw ASCII/alpha letter count. |
| 9 | `digit_cnt` | `0` | `num_digits` (#8) | **Exact match**. |
| 10 | `special_cnt` | `7` | None (`!= num_special_chars`) | **Incompatible**: CSV counts all non-alnum (`7` for `https://www.rmit.edu.au/`); Base #9 excludes `:/._?=&-` (`0`). |
| 11 | `eq_cnt` | `0` | Partial (`has_equal_symbol` #15) | CSV is count; Base #15 is binary `0\|1`. |
| 12 | `qm_cnt` | `0` | None | Count of `?`. |
| 13 | `amp_cnt` | `0` | Partial (`num_params` #12) | CSV is count of `&`; Base #12 is `len(query.split("&"))` if query else `0`. |
| 14 | `dot_cnt` | `3` | `num_dots` (#4) | **Exact match**. |
| 15 | `dash_cnt` | `0` | `num_hyphens` (#5) | **Exact match**. |
| 16 | `under_cnt` | `0` | `num_underscores` (#6) | **Exact match**. |
| 17 | `letter_ratio` | `0.708333333` | None (`EXTENDED` #30) | Matches `EXTENDED_FEATURE_NAMES` #30. |
| 18 | `digit_ratio` | `0` | None (`EXTENDED` #31) | Matches `EXTENDED_FEATURE_NAMES` #31. |
| 19 | `spec_ratio` | `0.291666667` | None (`EXTENDED` #32) | Matches `EXTENDED_FEATURE_NAMES` #32 `special_char_ratio`. |
| 20 | `is_https` | `1` | None (`EXTENDED` #28) | Matches `EXTENDED_FEATURE_NAMES` #28. |
| 21 | `slash_cnt` | `3` | `num_slashes` (#7) | **Exact match**. |
| 22 | `entropy` | `3.709147917` | `entropy_url` (#20) | Unrounded float in CSV vs 4-decimal rounded in Python/TS. |
| 23 | `path_len` | `1` | `path_length` (#2) | Computed on raw URL (`/` = 1); `canonicalize_url` strips trailing `/` -> `0`. |
| 24 | `query_len` | `0` | `query_length` (#3) | **Exact match**. |

---

## 4. Missing or Incompatible Fields

Out of the **28 base features**, **10** map directly (`url_length`, `path_length`, `query_length`, `num_dots`, `num_hyphens`, `num_underscores`, `num_slashes`, `num_digits`, `is_ip_address`, `entropy_url`), **5** are semantically incompatible or count-vs-binary (`hostname_length` vs `dom_len`, `num_special_chars` vs `special_cnt`, `num_subdomains`, `num_params` vs `amp_cnt`, `has_equal_symbol` vs `eq_cnt`), and **13** are **completely absent** from `Dataset.csv`:

1. `num_suspicious_keywords`
2. `num_percent_symbols`
3. `has_at_symbol`
4. `is_known_shortener`
5. `is_suspicious_tld`
6. `has_embedded_domain_in_path`
7. `entropy_hostname`
8. `entropy_path`
9. `entropy_query`
10. `is_punycode`
11. `is_mixed_script`
12. `homoglyph_count`
13. `brand_impersonation_flag`

**Conclusion**: All 69 features must be computed uniformly from the URL string by the Python engine; precomputed CSV columns in `Dataset.csv` must NOT be mixed with freshly extracted features without recomputation.

---

## 5. Proposed 69-Feature Output Schema

To meet the 69-feature target without inventing definitions or retaining duplicates (`is_malware_drop_composite` removed), the schema combines:
- **Indices 0–27 (28)**: `FEATURE_NAMES` (28 base features).
- **Indices 28–40 (13)**: Remaining features from `EXTENDED_FEATURE_NAMES`.
- **Indices 41–53 (13)**: Remaining implemented features from `extract_advanced_url_features()` (excluding duplicate `is_malware_drop_composite`).
- **Indices 54–61 (8)**: Remaining implemented numeric features from `extract_unicode_features()` (`has_non_ascii`), `extract_brand_impersonation_features()` (3), `extract_url_feature_dict()["_meta"]` (`host_num_hyphens`, `host_suspicious_keywords`), and `inference_engine.py` / `urlDetector.ts` (`host_digits`, `is_high_risk_paas`).
- **Indices 62–68 (7)**: Remaining numeric features present in `Dataset.csv` (`dom_len`, `tld_len`, `letter_cnt`, `special_cnt`, `eq_cnt`, `qm_cnt`, `amp_cnt`).

**Non-feature metadata columns** (kept separate): `original_url`, `extraction_url`, `canonical_url`, `label` (`0|1`), `label_raw`, `hostname`, `dom`, `tld`, `impersonated_brand`, `redirect_status`, `redirect_final_url`, `redirect_error`.

| Index | Feature Name | Group | Type | Source |
|---:|---|---|---|---|
| 0–27 | *(28 Base Features — see Section 1)* | Base (28) | `int`/`float` | `FEATURE_NAMES` |
| 28–40 | *(13 Extended Features — see Section 2)* | Extended (13) | `int`/`float` | `EXTENDED_FEATURE_NAMES[28:]` |
| 41 | `redirect_hop_count` | Redirect | `int\|None` | `extract_advanced_url_features` |
| 42 | `cross_domain_redirect_count` | Redirect | `int\|None` | `extract_advanced_url_features` |
| 43 | `protocol_downgrade_flag` | Redirect | `int\|None` | `extract_advanced_url_features` |
| 44 | `shortener_resolved_flag` | Redirect | `int` (`0\|1`) | `extract_advanced_url_features` |
| 45 | `shortener_unresolved_flag` | Redirect | `int` (`0\|1`) | `extract_advanced_url_features` |
| 46 | `shortener_slug_entropy` | Lexical/Entropy | `float` | `extract_advanced_url_features` |
| 47 | `has_port_obfuscation` | Structural | `int` (`0\|1`) | `extract_advanced_url_features` |
| 48 | `is_upload_drop_dir` | Payload/Drop | `int` (`0\|1`) | `extract_advanced_url_features` |
| 49 | `has_random_hash_filename` | Payload/Drop | `int` (`0\|1`) | `extract_advanced_url_features` |
| 50 | `is_http_non_ssl` | Protocol | `int` (`0\|1`) | `extract_advanced_url_features` |
| 51 | `has_userinfo_at_obfuscation` | Obfuscation | `int` (`0\|1`) | `extract_advanced_url_features` |
| 52 | `is_abused_dynamic_host` | Domain | `int` (`0\|1`) | `extract_advanced_url_features` |
| 53 | `is_abused_paas_host` | Domain | `int` (`0\|1`) | `extract_advanced_url_features` |
| 54 | `has_non_ascii` | Unicode | `int` (`0\|1`) | `extract_unicode_features` |
| 55 | `brand_max_similarity` | Brand | `float` | `extract_brand_impersonation_features` |
| 56 | `brand_in_subdomain` | Brand | `int` (`0\|1`) | `extract_brand_impersonation_features` |
| 57 | `brand_in_path` | Brand | `int` (`0\|1`) | `extract_brand_impersonation_features` |
| 58 | `host_num_hyphens` | Host Lexical | `int` | `extract_url_feature_dict["_meta"]` |
| 59 | `host_suspicious_keywords` | Host Lexical | `int` | `extract_url_feature_dict["_meta"]` |
| 60 | `host_digits` | Host Lexical | `int` | `inference_engine.py:210` / `urlDetector.ts:781` |
| 61 | `is_high_risk_paas` | Domain | `int` (`0\|1`) | `inference_engine.py:195` / `urlDetector.ts:751` |
| 62 | `dom_len` | Dataset.csv | `int` | `Dataset.csv` (`len(dom)`) |
| 63 | `tld_len` | Dataset.csv | `int` | `Dataset.csv` (`len(tld)`) |
| 64 | `letter_cnt` | Dataset.csv | `int` | `Dataset.csv` (`sum(c.isalpha())`) |
| 65 | `special_cnt` | Dataset.csv | `int` | `Dataset.csv` (`url_len - letter_cnt - digit_cnt`) |
| 66 | `eq_cnt` | Dataset.csv | `int` | `Dataset.csv` (`url.count("=")`) |
| 67 | `qm_cnt` | Dataset.csv | `int` | `Dataset.csv` (`url.count("?")`) |
| 68 | `amp_cnt` | Dataset.csv | `int` | `Dataset.csv` (`url.count("&")`) |

---

## 6. Calculation Definitions & Data Types

- **URL Normalization**: Trim surrounding whitespace (`raw.strip()`), prepend `http://` if `"://"` is missing, and preserve trailing `/`. Store `original_url` and `canonical_url` (`canonicalize_url_for_comparison(extraction_url)`) as separate metadata columns, and compute all 69 features from `extraction_url`.
- **Redirect-Dependent Features**: Use `None` (serialized as null/empty) when unavailable (`not_attempted`, `failed`, `blocked_security`) alongside `redirect_status` metadata, rather than conflating unavailable with `0`. See [SCHEMA_RECONCILIATION.md](file:///e:/PROJECTS/Feature_Extractor/reports/feature_extraction/SCHEMA_RECONCILIATION.md#L103-L111).
- **Entropy**: Shannon entropy `-\sum p \log_2(p)` rounded to 4 decimal places (`calculate_shannon_entropy` / `calculateEntropy`), `0.0` for empty strings.
- **Data Types**: All counts and binary flags are `int` (`0`/`1` or `>=0`); ratios, entropies, `brand_max_similarity`, and `char_ngram_phishing_score` are `float`.

---

## 7. Python / TypeScript Parity Risks

Inspected differences between `src/features/*.py` and `src/engine/urlDetector.ts`:
1. **`is_ip_address`**: Python `ipaddress.ip_address` supports IPv4 + IPv6; TS regex `/^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/` is IPv4-only.
2. **`is_known_shortener`**: Python `domain_features.py` checks exact `hostname in KNOWN_SHORTENERS`; TS `isKnownShortenerHost` strips `www.` and checks subdomain suffixes (`.s`).
3. **`homoglyph_count`**: Python `CONFUSABLE_MAP` has 41 entries (31 Cyrillic/Greek + 10 fullwidth digits `０-９`); TS `CONFUSABLE_MAP` has only 31 (missing fullwidth digits).
4. **`is_mixed_script`**: Python uses `unicodedata.name()` across 6 scripts; TS uses a char-code regex that omits Arabic/Hebrew/Devanagari script separation logic and treats any non-ASCII char matching the regex as non-Latin.
5. **`num_special_chars`**: Python uses `c.isalnum()` (Unicode-aware); TS uses `[a-zA-Z0-9]` (ASCII-only).
6. **`num_subdomains`**: TS filters empty labels (`split(".").filter(Boolean)`); Python `domain_features.py` does `hostname.split(".")` without filtering empty labels (e.g., trailing dot).
7. **Default scheme on redirect resolution**: `src/server/urlResolver.ts` and `redirect_analysis.py` prepend `https://` when scheme is missing, whereas `url_features.py` and `loader.py` prepend `http://`.

---

## 8. URL Expansion Architecture

Inspected components:
- `isShortenerOrRedirectUrl()` (`src/engine/urlDetector.ts:479-484`) — client-side shortener + embedded-param check.
- `resolveUrlViaApi()` (`src/engine/urlDetector.ts:486-500`) — browser `fetch('/api/resolve-url')` wrapper.
- `api/resolve-url.ts` — Vercel serverless endpoint delegating to `resolveRedirectChainNode()`.
- `src/server/urlResolver.ts` — Node.js SSRF-hardened redirect tracer (DNS lookup, private IPv4/IPv6 blocking, `HEAD`/`GET` manual redirects up to 8 hops, 8 KB HTML meta-refresh & JS `window.location` extraction).
- `src/security/redirect_analysis.py` — Existing Python equivalent (`analyze_redirect_risk_offline`, `resolve_redirect_chain`, `canonicalize_url_for_comparison`).

**Reuse vs. New Implementation**:
- TypeScript files (`api/resolve-url.ts`, `urlResolver.ts`, `urlDetector.ts`) cannot be executed directly by a standalone Python engine.
- `src/security/redirect_analysis.py` already implements SSRF-protected HTTP redirect tracing and offline embedded-URL extraction (URL-decoded + Base64) and should be **reused/adapted** in the standalone Python engine, adding JS `window.location` extraction (present in `urlResolver.ts` but absent in `redirect_analysis.py`) and optional batch concurrency/caching.

---

## 9. Security Requirements

1. **SSRF Protection**: Resolve hostnames before each hop and block all private, loopback, link-local, multicast, reserved, unspecified, and CGNAT IPv4/IPv6 ranges (matching `urlResolver.ts` and `redirect_analysis.py`).
2. **Protocol Restriction**: Allow `http` and `https` schemes only; reject `file://`, `javascript:`, `data:`, `ftp://`.
3. **Zero Script Execution**: Never execute JS or render HTML; inspect at most 8 KB of response body for static `<meta http-equiv="refresh">` or `location` regexes.
4. **Loop & Resource Bounds**: Enforce `max_hops <= 8`, per-hop timeout (`<= 4.0s`), visited-URL cycle detection, and offline mode (`resolve_shorteners=False`) for high-throughput batch runs.
5. **CSV Injection Safety**: Preserve raw URLs safely on export without formula evaluation.

---

## 10. Validation Methodology (All Three Datasets)

Validation is separated into four independent layers (without using classifier accuracy as a proxy for feature correctness, and without requiring benign URLs to have zero suspicious indicators):

1. **Feature Calculation Correctness**: Unit tests with known synthetic URLs (IPv4/IPv6, punycode `xn--`, Cyrillic homoglyphs, brand typosquatting, Base64/hex payloads, `.exe` drops, schemeless URLs) and exact parity checks against `src/features/url_features.py` and the 10 directly matching `Dataset.csv` columns (`url_len`, `digit_cnt`, `dot_cnt`, `dash_cnt`, `under_cnt`, `slash_cnt`, `is_ip`, `path_len`, `query_len`, `entropy` within `1e-4`).
2. **Dataset Ingestion Correctness**: Verify case-insensitive `url`/`URL` detection, label mapping (`0`/`normal` -> `0`, `1`/`phishing` -> `1`), row counts (`116,600` for `Dataset.csv`, `500` for `benurls500.csv`, `1,000` for `benandphish1k.csv`), schemeless URL normalization, and zero `NaN`/`Inf` values across all 69 features.
3. **Redirect Resolution Correctness**: Mocked HTTP 301/302/meta-refresh chains, cycle detection, hop cap (`<= 8`), and SSRF unit tests blocking private/loopback/link-local/CGNAT IPv4 & IPv6 ranges.
4. **Statistical Analysis of Feature Distributions**: Report min/max/mean/std/quantiles across `Dataset.csv`, `benurls500.csv`, and `benandphish1k.csv` to verify expected numerical ranges and variance.

---

## 11. Recommended Files to Create (Standalone Python Engine)

In `e:\PROJECTS\Feature_Extractor` (without modifying `E:\PROJECTS\Phishing-URL-Detection-Model-GA`):
- `feature_extractor/__init__.py`
- `feature_extractor/schema.py` (69-feature ordered schema + metadata columns)
- `feature_extractor/normalizer.py` (URL parsing, scheme handling, canonicalization)
- `feature_extractor/base_features.py` (28 base features)
- `feature_extractor/extended_features.py` (remaining 41 / 40+1 features)
- `feature_extractor/redirect_resolver.py` (SSRF-safe HTTP + offline redirect resolver)
- `feature_extractor/dataset_reader.py` (handles `url`/`URL`, `0`/`1`/`normal`/`phishing`)
- `feature_extractor/validator.py` (schema, dtype, NaN/Inf, range checks)
- `feature_extractor/batch_processor.py` & `exporter.py` (CLI + CSV export)
- `tests/` (unit, parity, SSRF security, and 3-dataset integration tests)

---

## 12. Implementation Sequence

1. **Approve 69-feature schema** (confirm `host_digits` at index 61, `Dataset.csv` count columns at 62–68, and the `http://`-prepend / preserve-trailing-`/` normalization convention).
2. Implement `schema.py`, `normalizer.py`, and `dataset_reader.py`.
3. Implement `base_features.py` (28) and `extended_features.py` (remaining 41).
4. Implement `redirect_resolver.py` with SSRF unit tests and offline mode.
5. Implement `validator.py`, `batch_processor.py`, and `exporter.py`.
6. Run full validation suite against `Dataset.csv`, `benurls500.csv`, and `benandphish1k.csv`.
