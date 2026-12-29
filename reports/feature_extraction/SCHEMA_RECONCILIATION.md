# Phase 1C — Final Feature Schema Consistency Check & Reconciliation

**Baseline Repository**: `E:\PROJECTS\Phishing-URL-Detection-Model-GA` (`main` at `7d3eca4`)  
**Target Workspace**: `e:\PROJECTS\Feature_Extractor`  
**Status**: Phase 1C Read-Only Consistency Check Complete — Ready for Implementation Approval

---

## 1. Duplicate Resolution (`is_executable_drop` vs. `is_malware_drop_composite`)

- **`is_executable_drop`** (`url_features.py:236-239`) is used in `EXTENDED_FEATURE_NAMES` (index 38, `train_stacking.py`) and `inference_engine.py:164`.
- **`is_malware_drop_composite`** (`url_features.py:257`) is defined as `1 if (is_executable_drop and (is_upload_drop_dir or has_random_hash_filename)) else is_executable_drop`, which is mathematically identical to `is_executable_drop`.
- **Repository Usage Check**: Searching `src/` and `scripts/` confirms `is_malware_drop_composite` is **not** used by `student_model.json`, `train_stacking.py`, `train_baselines.py`, `inference_engine.py`, or `urlDetector.ts`.
- **Decision**: **Remove `is_malware_drop_composite`** from the 69-feature schema. Retain `is_executable_drop` only.
- **Replacement Legitimate Feature**: Include **`is_high_risk_paas`** (`int`, `0|1`), which is actively implemented and used in `inference_engine.py:195,204,215,235,266` and `urlDetector.ts:751` (`1` if hostname matches or is a subdomain of `firebaseapp.com`, `web.app`, or `workers.dev`).

---

## 2. Clarification of the Two `_meta` Fields

In `src/features/url_features.py:116-125`, `extract_url_feature_dict()["_meta"]` returns 8 keys. Three are string/nullable metadata (`hostname`, `tld`, `impersonated_brand`), three are already in the numeric vector (`is_abused_dynamic_host`, `is_abused_paas_host`, `brand_max_similarity`), and **two** are distinct numeric host-level features:

1. **`host_num_hyphens`** (`int`, `url_features.py:121`): `hostname.count("-")`. Counts hyphens in the hostname. Used in `inference_engine.py:194,217,239,263` and `urlDetector.ts:753`. **Retained in numeric vector (Index 59).**
2. **`host_suspicious_keywords`** (`int`, `url_features.py:122`): `sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in hostname)`. Counts suspicious keywords in the hostname (distinct from full-URL `num_suspicious_keywords`). Used in `inference_engine.py:193,213` and `urlDetector.ts:754`. **Retained in numeric vector (Index 60).**

---

## 3. Transparent Feature Count Arithmetic

```
  28  Base features (FEATURE_NAMES: indices 0–27)
+ 13  Additional extended features (EXTENDED_FEATURE_NAMES[28:]: indices 28–40)
+ 13  Advanced features (extract_advanced_url_features, excluding duplicate is_malware_drop_composite: indices 41–53)
+  8  Explicitly listed additional implemented features:
        has_non_ascii (54), brand_max_similarity (55), brand_in_subdomain (56),
        brand_in_path (57), host_num_hyphens (58), host_suspicious_keywords (59),
        host_digits (60), is_high_risk_paas (61)
+  7  Dataset.csv compatibility features:
        dom_len (62), tld_len (63), letter_cnt (64), special_cnt (65),
        eq_cnt (66), qm_cnt (67), amp_cnt (68)
----
= 69  Unique numeric features (indices 0–68)
```

---

## 4. Definitive 69-Feature Ordered Schema

| Idx | Feature Name | Type | Exact Calculation Formula | Input Source | Network Req. | Used by Existing Model |
|---:|---|---|---|---|---|---|
| 0 | `url_length` | `int` | `len(extraction_url)` | `extraction_url` | No | Student Tree, Stacking |
| 1 | `hostname_length` | `int` | `len(hostname)` | `parsed.hostname` | No | Student Tree, Stacking |
| 2 | `path_length` | `int` | `len(path)` | `parsed.path` | No | Student Tree, Stacking |
| 3 | `query_length` | `int` | `len(query)` (excludes `?`) | `parsed.query` | No | Student Tree, Stacking |
| 4 | `num_dots` | `int` | `extraction_url.count(".")` | `extraction_url` | No | Student Tree, Stacking |
| 5 | `num_hyphens` | `int` | `extraction_url.count("-")` | `extraction_url` | No | Student Tree, Stacking |
| 6 | `num_underscores` | `int` | `extraction_url.count("_")` | `extraction_url` | No | Student Tree, Stacking |
| 7 | `num_slashes` | `int` | `extraction_url.count("/")` | `extraction_url` | No | Student Tree, Stacking |
| 8 | `num_digits` | `int` | `sum(c.isdigit() for c in extraction_url)` | `extraction_url` | No | Student Tree, Stacking |
| 9 | `num_special_chars` | `int` | Count of `c` in `extraction_url` where `not c.isalnum()` and `c not in ":/._?=&-"` | `extraction_url` | No | Student Tree, Stacking |
| 10 | `num_suspicious_keywords` | `int` | Count of 47 `SUSPICIOUS_KEYWORDS` substrings in `extraction_url.lower()` | `extraction_url` | No | Student Tree, Stacking |
| 11 | `num_subdomains` | `int` | `max(0, len(hostname.split(".")) - 2)` if `len(labels) >= 2` else `0` | `hostname` | No | Student Tree, Stacking |
| 12 | `num_params` | `int` | `len(query.split("&")) if query else 0` | `parsed.query` | No | Student Tree, Stacking |
| 13 | `num_percent_symbols` | `int` | `extraction_url.count("%")` | `extraction_url` | No | Student Tree, Stacking |
| 14 | `has_at_symbol` | `int` | `1 if "@" in extraction_url else 0` | `extraction_url` | No | Student Tree, Stacking |
| 15 | `has_equal_symbol` | `int` | `1 if "=" in extraction_url else 0` | `extraction_url` | No | Student Tree, Stacking |
| 16 | `is_ip_address` | `int` | `1` if `ipaddress.ip_address(hostname)` (or stripped `:port`) succeeds, else `0` | `hostname` | No | Student Tree, Stacking |
| 17 | `is_known_shortener` | `int` | `1 if hostname in KNOWN_SHORTENERS else 0` (52 domains) | `hostname` | No | Student Tree, Stacking |
| 18 | `is_suspicious_tld` | `int` | `1 if labels[-1] in SUSPICIOUS_TLDS else 0` (39 TLDs) | `hostname` | No | Student Tree, Stacking |
| 19 | `has_embedded_domain_in_path` | `int` | `1` if any `{".com",".net",".org",".xyz",".top"}` in `path.lower()` | `parsed.path` | No | Student Tree, Stacking |
| 20 | `entropy_url` | `float` | `round(shannon_entropy(extraction_url), 4)` | `extraction_url` | No | Student Tree, Stacking |
| 21 | `entropy_hostname` | `float` | `round(shannon_entropy(hostname), 4)` | `hostname` | No | Student Tree, Stacking |
| 22 | `entropy_path` | `float` | `round(shannon_entropy(path), 4)` | `parsed.path` | No | Student Tree, Stacking |
| 23 | `entropy_query` | `float` | `round(shannon_entropy(query), 4)` | `parsed.query` | No | Student Tree, Stacking |
| 24 | `is_punycode` | `int` | `1 if "xn--" in hostname else 0` | `hostname` | No | Student Tree, Stacking |
| 25 | `is_mixed_script` | `int` | `1` if >1 Unicode script among 6 scripts in `hostname` | `hostname` | No | Student Tree, Stacking |
| 26 | `homoglyph_count` | `int` | Count of `hostname` chars in `CONFUSABLE_MAP` (41 entries) | `hostname` | No | Student Tree, Stacking |
| 27 | `brand_impersonation_flag` | `int` | `1` if non-official host matches brand alias (`SequenceMatcher >= 0.85` or substring/leetspeak) | `hostname`, `extraction_url` | No | Student Tree, Stacking |
| 28 | `is_https` | `int` | `1 if extraction_url.lower().startswith("https://") else 0` | `extraction_url` | No | Stacking |
| 29 | `has_www_prefix` | `int` | `1 if "://www." in extraction_url.lower() else 0` | `extraction_url` | No | Stacking |
| 30 | `letter_ratio` | `float` | `sum(c.isalpha()) / max(len(extraction_url), 1)` | `extraction_url` | No | Stacking |
| 31 | `digit_ratio` | `float` | `sum(c.isdigit()) / max(len(extraction_url), 1)` | `extraction_url` | No | Stacking |
| 32 | `special_char_ratio` | `float` | `(ulen - letter_cnt - digit_cnt) / ulen` | `extraction_url` | No | Stacking |
| 33 | `max_path_token_entropy` | `float` | `max(shannon_entropy(seg) for seg in path.split("/") if seg)` or `0.0` | `parsed.path` | No | Stacking |
| 34 | `has_encoded_payload` | `int` | `1` if hex (`[0-9a-f]{24,}`) or Base64 blob in `path?query` | `path`, `query` | No | Stacking |
| 35 | `consonant_cluster_anomaly` | `int` | `1` if `>=5` consecutive consonants in `core_domain` alpha or (`len >= 8` and `vowel_ratio < 0.15`) | `hostname` | No | Stacking |
| 36 | `max_consecutive_digits` | `int` | `max((len(r) for r in re.findall(r"\d+", extraction_url)), default=0)` | `extraction_url` | No | Stacking |
| 37 | `has_double_extension_or_script` | `int` | Regex for `.com/.net/.org/.pdf/.doc/.docx` + script/archive or `/(login\|signin\|verify\|auth).(php\|asp\|aspx\|jsp)` | `extraction_url` | No | Stacking |
| 38 | `is_executable_drop` | `int` | Regex `\.(exe\|scr\|bin\|msi\|apk\|bat\|cmd\|vbs\|vbe\|dll\|iso\|hta\|elf\|sh\|pif\|dmg\|pkg)(\?\|$)` on `path.lower()` | `parsed.path` | No | Stacking, Inference |
| 39 | `char_ngram_phishing_score` | `float` | `round(min(1.0, hits * 0.25), 4)` across 20 `PHISHING_NGRAM_TOKENS` | `extraction_url` | No | Stacking, Inference |
| 40 | `vowel_ratio` | `float` | `round(vowels / len(alpha_chars), 4)` in `core_domain` (`0.4` if empty) | `hostname` | No | Stacking, Inference |
| 41 | `redirect_hop_count` | `int\|None` | Number of HTTP/client redirect hops (`None` if unavailable; see Sec. 6) | Redirect resolver | **Yes** | Inference |
| 42 | `cross_domain_redirect_count` | `int\|None` | `max(0, distinct_hosts - 1)` across redirect chain (`None` if unavailable) | Redirect resolver | **Yes** | Inference |
| 43 | `protocol_downgrade_flag` | `int\|None` | `1` if `https` -> `http` in chain, `0` if not, `None` if unavailable | Redirect resolver | **Yes** | Inference |
| 44 | `shortener_resolved_flag` | `int` | `1` if `is_known_shortener == 1` and redirect resolved, else `0` | Redirect resolver | **Yes** | Inference |
| 45 | `shortener_unresolved_flag` | `int` | `1` if `is_known_shortener == 1` and not resolved, else `0` | Redirect resolver | **Yes** | Inference |
| 46 | `shortener_slug_entropy` | `float` | `shannon_entropy(segments[0])` if `segments` non-empty else `0.0` | `parsed.path` | No | Advanced dict |
| 47 | `has_port_obfuscation` | `int` | `1 if parsed.port is not None and parsed.port not in (80, 443) else 0` | `parsed.port` | No | Inference |
| 48 | `is_upload_drop_dir` | `int` | Regex `/(uploads?\|drop\|files?\|temp\|attachments?\|wp-content/uploads?\|dl\|download\|bin)/` on `path.lower()` | `parsed.path` | No | Inference |
| 49 | `has_random_hash_filename` | `int` | `1` if filename stem `len >= 8` and (hex16+ or alnum with `entropy >= 3.0`) | `parsed.path` | No | Inference |
| 50 | `is_http_non_ssl` | `int` | `1 if parsed.scheme.lower() == "http" else 0` | `parsed.scheme` | No | Inference |
| 51 | `has_userinfo_at_obfuscation` | `int` | `1 if (parsed.username is not None or "@" in parsed.netloc) else 0` | `parsed.netloc` | No | Inference |
| 52 | `is_abused_dynamic_host` | `int` | `1` if `hostname` matches or is subdomain of 14 `ABUSED_DYNAMIC_OR_FREE_HOSTS` | `hostname` | No | Inference |
| 53 | `is_abused_paas_host` | `int` | `1` if `hostname` matches or is subdomain of 16 `ABUSED_PAAS_HOSTING_SUFFIXES` | `hostname` | No | Inference |
| 54 | `has_non_ascii` | `int` | `1 if any(ord(c) > 127 for c in hostname) else 0` | `hostname` | No | `unicode_features` |
| 55 | `brand_max_similarity` | `float` | Max `SequenceMatcher` ratio (`0.0–1.0`, 4 decimals) against brand aliases | `hostname` | No | Inference |
| 56 | `brand_in_subdomain` | `int` | `1` if brand alias (or leetspeak variant) in subdomain labels | `hostname` | No | `brand_detection` |
| 57 | `brand_in_path` | `int` | `1` if brand alias in URL path of non-official domain | `extraction_url` | No | `brand_detection` |
| 58 | `host_num_hyphens` | `int` | `hostname.count("-")` | `hostname` | No | Inference (`_meta`) |
| 59 | `host_suspicious_keywords` | `int` | `sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in hostname)` | `hostname` | No | Inference (`_meta`) |
| 60 | `host_digits` | `int` | `sum(c.isdigit() for c in hostname)` | `hostname` | No | Inference |
| 61 | `is_high_risk_paas` | `int` | `1` if `hostname` matches/subdomain of `{firebaseapp.com, web.app, workers.dev}` | `hostname` | No | Inference |
| 62 | `dom_len` | `int` | `len(registered_domain)` (public-suffix domain without subdomains) | `hostname` | No | `Dataset.csv` |
| 63 | `tld_len` | `int` | `len(public_suffix_tld)` | `hostname` | No | `Dataset.csv` |
| 64 | `letter_cnt` | `int` | `sum(c.isalpha() for c in extraction_url)` | `extraction_url` | No | `Dataset.csv` |
| 65 | `special_cnt` | `int` | `len(extraction_url) - letter_cnt - num_digits` | `extraction_url` | No | `Dataset.csv` |
| 66 | `eq_cnt` | `int` | `extraction_url.count("=")` | `extraction_url` | No | `Dataset.csv` |
| 67 | `qm_cnt` | `int` | `extraction_url.count("?")` | `extraction_url` | No | `Dataset.csv` |
| 68 | `amp_cnt` | `int` | `extraction_url.count("&")` | `extraction_url` | No | `Dataset.csv` |

---

## 5. Confirmed Normalization Convention & Parity Impact

1. **Trim surrounding whitespace**: `s = raw.strip()`.
2. **Add `http://` if scheme is missing**: `extraction_url = s if "://" in s else f"http://{s}"`.
3. **Preserve trailing slashes**: Do not strip trailing `/`.
4. **Metadata separation**: Store `original_url` (exact input) and `canonical_url` (`canonicalize_url_for_comparison(extraction_url)`) as separate metadata columns.
5. **Calculate all 69 features from `extraction_url`**.

**Parity Impact**:
- **`Dataset.csv`**: All rows already include `http://` or `https://` and preserve trailing `/`, so `extraction_url == raw.strip()`—giving exact 1:1 parity on `url_len`, `path_len`, `slash_cnt`, `dot_cnt`, `dash_cnt`, `under_cnt`, `digit_cnt`, `is_ip`, `query_len`, and `entropy`.
- **`benurls500.csv` & `benandphish1k.csv`**: Prepending `http://` before both lexical counts and `urlparse` eliminates the mismatch in `url_features.py` where `len(clean_url)` excluded `http://` while `urlparse` added it, and fixes `has_www_prefix` / `is_http_non_ssl` on schemeless URLs.
- **Existing Models (`train_stacking.py`, `student_model.json`)**: `train_stacking.py` used `loader.py:canonicalize_url()` which strips trailing `/`. Preserving trailing `/` can differ by 1 character on `url_length`, `path_length`, `num_slashes`, and `entropy_url` for root/trailing-slash URLs.

---

## 6. Redirect-Dependent Feature Semantics

To avoid conflating unavailable/blocked states with numeric `0`, redirect-dependent features use nullable `int|None` (serialized as empty/null in CSV) paired with a `redirect_status` metadata column (`"not_attempted" | "resolved" | "failed" | "blocked_security" | "not_applicable"`):

| State | `redirect_hop_count` | `cross_domain_redirect_count` | `protocol_downgrade_flag` | `shortener_resolved_flag` | `shortener_unresolved_flag` |
|---|---|---|---|---|---|
| **Not attempted** (offline mode) | `None` | `None` | `None` | `0` | `1` if `is_known_shortener` else `0` |
| **Successfully resolved** | `int >= 0` | `int >= 0` | `0\|1` | `1` if `is_known_shortener` else `0` | `0` |
| **Failed** (timeout / DNS / HTTP error) | `None` | `None` | `None` | `0` | `1` if `is_known_shortener` else `0` |
| **Blocked for security** (SSRF / non-public IP / bad scheme) | `None` | `None` | `None` | `0` | `1` if `is_known_shortener` else `0` |
| **Not applicable** (non-shortener, no redirect triggered) | `0` | `0` | `0` | `0` | `0` |

*(If a downstream ML model requires non-null inputs, an explicit model-adapter layer—not the extractor—handles imputation.)*
