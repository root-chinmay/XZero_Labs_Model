import os
import re
import pickle
import time
import numpy as np

from feature_extractor import (
    FEATURE_NAMES_69,
    extract_all_features,
    gate_url_before_model,
)
from feature_extractor.normalizer import normalize_for_extraction
from src.features.url_features import (
    adapt_69_features_for_model,
    normalize_redirect_info,
)
from src.features.message_features import extract_message_features
from src.explainability.local_explainer import generate_local_explanation
from src.models.student_model import LightweightTreeInterpreter
from src.security.redirect_analysis import (
    analyze_redirect_risk_offline,
    resolve_redirect_chain,
    canonicalize_url_for_comparison,
)


OFFICIAL_MAJOR_DOMAINS = (
    "google.com", "github.com", "wikipedia.org", "python.org", "mozilla.org",
    "amazon.com", "amazon.in", "apple.com", "icloud.com", "microsoft.com",
    "live.com", "office.com", "outlook.com", "paypal.com", "youtube.com",
    "linkedin.com", "stackoverflow.com", "cloudflare.com", "vercel.com",
    "npmjs.com", "adobe.com", "dropbox.com", "zoom.us", "slack.com",
    "stripe.com", "shopify.com", "openai.com", "bbc.com", "nytimes.com",
    "arxiv.org", "ieee.org", "acm.org", "facebook.com", "instagram.com",
    "whatsapp.com", "netflix.com", "chase.com", "bankofamerica.com",
    "wellsfargo.com", "coinbase.com", "binance.com", "dhl.com", "fedex.com",
    "usps.com", "steampowered.com", "steamcommunity.com", "metamask.io",
    "telegram.org", "discord.com", "spotify.com", "hdfcbank.com",
    "icicibank.com", "sbi.co.in", "paytm.com", "citibank.com", "hsbc.com",
    "irs.gov", "stanford.edu", "mit.edu",
)


class URLThreatDetectionInferenceEngine:
    """
    Unified URL Threat Detection Mobile & Research Inference Engine.
    Powered by the canonical 69-feature `feature_extractor` package:
    executes 69-feature extraction, calibrated probability estimation,
    split conformal prediction sets, OOD detection, safe shortener destination
    resolution, optional pre-model URL status/expiration gating, and explainability.
    """

    def __init__(
        self,
        model_path: str = "models/exported/student_model.json",
        char_model_path: str = "models/exported/char_ngram_model.pkl",
        stacking_model_path: str = "models/checkpoints/stacking_model.pkl",
        use_stacking: bool = False,
        q_hat: float = 0.62,
    ):
        self.model_path = model_path
        self.char_model_path = char_model_path
        self.stacking_model_path = stacking_model_path
        self.use_stacking = use_stacking
        self.q_hat = q_hat
        self.version = "2.0.0"
        self.interpreter = None
        self.char_ngram_model = None
        self.stacking_model = None
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path):
            self.interpreter = LightweightTreeInterpreter.load_from_json(self.model_path)
        else:
            self.interpreter = None

        if self.char_model_path and os.path.exists(self.char_model_path):
            try:
                with open(self.char_model_path, "rb") as f:
                    self.char_ngram_model = pickle.load(f)
            except Exception:
                self.char_ngram_model = None

        if self.use_stacking and self.stacking_model_path and os.path.exists(self.stacking_model_path):
            try:
                with open(self.stacking_model_path, "rb") as f:
                    self.stacking_model = pickle.load(f)
            except Exception:
                self.stacking_model = None

    def _score_single_url(
        self,
        target_url: str,
        redirect_info: dict = None,
    ) -> tuple[float, float, float, dict, dict]:
        """
        Extract 69 features via `feature_extractor` and compute ML probability.
        Returns (raw_prob, char_prob, tree_prob, features_69, metadata).
        """
        norm_redirect = normalize_redirect_info(redirect_info)
        extracted = extract_all_features(target_url, redirect_info=norm_redirect)
        feats_69 = extracted["features"]
        ext_meta = extracted["metadata"]

        model_vec_69 = adapt_69_features_for_model(feats_69)

        if self.interpreter is not None:
            # Support both 69-feature (v2) and legacy 28-feature student trees cleanly
            n_expected = len(self.interpreter.feature_names)
            tree_vec = model_vec_69[:n_expected]
            tree_prob = self.interpreter.predict_proba_single(tree_vec)
        else:
            score = 0.05
            if feats_69.get("brand_impersonation_flag"):
                score += 0.45
            if feats_69.get("is_ip_address"):
                score += 0.40
            if feats_69.get("is_punycode") or feats_69.get("homoglyph_count", 0) > 0:
                score += 0.35
            if feats_69.get("is_known_shortener"):
                score += 0.25
            if feats_69.get("is_suspicious_tld"):
                score += 0.20
            if feats_69.get("num_suspicious_keywords", 0) >= 2:
                score += 0.20
            if feats_69.get("entropy_url", 0) >= 4.2:
                score += 0.15
            tree_prob = min(max(score, 0.01), 0.99)

        char_prob = float(tree_prob)
        if self.char_ngram_model is not None:
            vec = self.char_ngram_model["vectorizer"]
            clf = self.char_ngram_model["classifier"]
            extraction_url = ext_meta.get("extraction_url") or normalize_for_extraction(target_url)
            char_input = (
                re.sub(r"^(https?://)www\.", r"\1", extraction_url, flags=re.IGNORECASE)
                if self.char_ngram_model.get("strip_www")
                else extraction_url
            )
            char_prob = float(clf.predict_proba(vec.transform([char_input]))[0, 1])

            if self.stacking_model is not None:
                stack_vec = np.array([model_vec_69 + [char_prob]], dtype=np.float32)
                raw_prob = float(self.stacking_model.predict_proba(stack_vec)[0, 1])
            else:
                raw_prob = 0.80 * char_prob + 0.20 * float(tree_prob)
        else:
            raw_prob = float(tree_prob)

        return float(raw_prob), float(char_prob), float(tree_prob), feats_69, ext_meta

    def analyze_url(
        self,
        url: str,
        message_text: str = None,
        resolve_shorteners: bool = True,
        redirect_info: dict = None,
        check_url_status: bool = False,
    ) -> dict:
        """
        Analyze a URL using the 69-feature extractor and trained models.
        When `check_url_status=True`, runs the pre-model URL expansion & expiration gate
        from `feature_extractor.url_status` and returns `expired` / `blocked_security`
        before running model inference when applicable.
        """
        if not url or not url.strip():
            raise ValueError("URL cannot be empty.")

        url_clean = url.strip()
        t_start = time.perf_counter()

        # Optional pre-model live expansion + expiration gate (Shlok's url_status module)
        status_gate = None
        if check_url_status:
            status_gate = gate_url_before_model(url_clean)
            if not status_gate["should_pass_to_model"]:
                processing_time_ms = round((time.perf_counter() - t_start) * 1000, 3)
                gate_label = status_gate["url_status"]  # "expired" or "blocked_security"
                return {
                    "url": url_clean,
                    "effective_url": status_gate["expanded_url"] or url_clean,
                    "classification": gate_label,
                    "url_status": status_gate["url_status"],
                    "is_expired": status_gate["is_expired"],
                    "should_pass_to_model": False,
                    "malicious_probability": 0.0,
                    "benign_probability": 0.0,
                    "risk_percentage": 0.0,
                    "benign_percentage": 0.0,
                    "prediction_confidence": "high",
                    "conformal_prediction_set": [gate_label],
                    "uncertainty_status": "low",
                    "out_of_distribution": False,
                    "available_modalities": ["url_status_gate"],
                    "top_reasons": [status_gate["reason"]],
                    "top_risk_factors": [status_gate["reason"]],
                    "processing_time_ms": processing_time_ms,
                    "redirect_info": redirect_info,
                    "features_69": None,
                    "extractor_metadata": {"url_status_gate": status_gate},
                    "advanced_features": {},
                    "feature_summary": {},
                    "model_version": self.version,
                }

        # 0. Pre-scan for shorteners & embedded open-redirect parameters
        offline_redirect = analyze_redirect_risk_offline(url_clean)
        is_input_shortener = bool(offline_redirect.get("is_known_shortener"))

        resolved_redirect = redirect_info
        if resolved_redirect is None and resolve_shorteners and is_input_shortener:
            resolved_redirect = resolve_redirect_chain(url_clean, max_hops=8, timeout=3.5)

        effective_url = url_clean
        used_resolved_target = False

        if resolved_redirect and (
            resolved_redirect.get("resolved_successfully")
            or resolved_redirect.get("redirect_status") == "resolved"
        ) and resolved_redirect.get("final_url"):
            effective_url = resolved_redirect["final_url"]
            used_resolved_target = True
        elif offline_redirect.get("has_redirect_param") and offline_redirect.get("potential_embedded_target"):
            embedded = offline_redirect["potential_embedded_target"]
            if isinstance(embedded, str) and embedded.lower().startswith(("http://", "https://")):
                effective_url = embedded
                used_resolved_target = True

        # Preserve canonical comparison URL while extracting 69 features via feature_extractor
        canonical_target = canonicalize_url_for_comparison(effective_url) or effective_url

        # 1. Extract all 69 features + score via trained 69-feature models
        raw_prob, char_prob, tree_prob, feats_69, ext_meta = self._score_single_url(
            canonical_target,
            redirect_info=resolved_redirect,
        )

        # Normalize shortener flags consistently when shortener was resolved or unresolved
        if is_input_shortener and not used_resolved_target:
            feats_69["shortener_unresolved_flag"] = 1
            feats_69["shortener_resolved_flag"] = 0
        elif is_input_shortener and used_resolved_target:
            feats_69["shortener_resolved_flag"] = 1
            feats_69["shortener_unresolved_flag"] = 0

        adv_feats = {
            "redirect_hop_count": int(feats_69["redirect_hop_count"] or 0),
            "cross_domain_redirect_count": int(feats_69["cross_domain_redirect_count"] or 0),
            "protocol_downgrade_flag": int(feats_69["protocol_downgrade_flag"] or 0),
            "shortener_resolved_flag": int(feats_69["shortener_resolved_flag"]),
            "shortener_unresolved_flag": int(feats_69["shortener_unresolved_flag"]),
            "shortener_slug_entropy": float(feats_69["shortener_slug_entropy"]),
            "max_path_token_entropy": float(feats_69["max_path_token_entropy"]),
            "has_encoded_payload": int(feats_69["has_encoded_payload"]),
            "consonant_cluster_anomaly": int(feats_69["consonant_cluster_anomaly"]),
            "max_consecutive_digits": int(feats_69["max_consecutive_digits"]),
            "has_port_obfuscation": int(feats_69["has_port_obfuscation"]),
            "has_double_extension_or_script": int(feats_69["has_double_extension_or_script"]),
            "is_executable_drop": int(feats_69["is_executable_drop"]),
            "is_upload_drop_dir": int(feats_69["is_upload_drop_dir"]),
            "has_random_hash_filename": int(feats_69["has_random_hash_filename"]),
            "is_malware_drop_composite": int(feats_69["is_executable_drop"]),
            "is_http_non_ssl": int(feats_69["is_http_non_ssl"]),
            "has_userinfo_at_obfuscation": int(feats_69["has_userinfo_at_obfuscation"]),
            "char_ngram_phishing_score": float(feats_69["char_ngram_phishing_score"]),
            "vowel_ratio": float(feats_69["vowel_ratio"]),
            "is_abused_dynamic_host": int(feats_69["is_abused_dynamic_host"]),
            "is_abused_paas_host": int(feats_69["is_abused_paas_host"]),
            "is_high_risk_paas": int(feats_69["is_high_risk_paas"]),
        }

        # 2. Probabilistic log-odds calibration driven directly by the 69 extracted features
        p_base = float(np.clip(raw_prob, 0.035, 0.94))
        log_odds = float(np.log(p_base / (1.0 - p_base)))

        if feats_69["is_executable_drop"]:
            log_odds += 3.6
            if feats_69["is_upload_drop_dir"]:
                log_odds += 1.1
            if feats_69["has_random_hash_filename"]:
                log_odds += 0.7
        if adv_feats["protocol_downgrade_flag"]:
            log_odds += 1.5
        if feats_69["has_userinfo_at_obfuscation"]:
            log_odds += 2.2
        if feats_69["has_encoded_payload"]:
            log_odds += 1.2
        if feats_69["has_port_obfuscation"]:
            log_odds += 1.0
        if feats_69["has_double_extension_or_script"]:
            log_odds += 1.1
        if feats_69["consonant_cluster_anomaly"]:
            log_odds += 2.2 if feats_69["vowel_ratio"] < 0.15 else 1.5
        if feats_69["char_ngram_phishing_score"] >= 0.25:
            log_odds += 1.3 * feats_69["char_ngram_phishing_score"]
        if adv_feats["cross_domain_redirect_count"] >= 3:
            log_odds += 0.8
        elif adv_feats["redirect_hop_count"] >= 4:
            log_odds += 0.6

        host_lower = ext_meta.get("hostname", "")
        num_kw = int(feats_69["num_suspicious_keywords"])
        host_kw = int(feats_69["host_suspicious_keywords"])
        host_hyphens = int(feats_69["host_num_hyphens"])
        host_digits = int(feats_69["host_digits"])
        is_high_risk_paas = bool(feats_69["is_high_risk_paas"])

        if feats_69["brand_impersonation_flag"]:
            log_odds += 2.4 * max(float(feats_69["brand_max_similarity"]), 0.85)
        if feats_69["is_ip_address"]:
            log_odds += 2.2
        if feats_69["is_punycode"] or feats_69["homoglyph_count"] > 0:
            log_odds += 2.2
        if feats_69["is_abused_dynamic_host"]:
            log_odds += 1.9
        elif is_high_risk_paas:
            log_odds += 2.0 if (num_kw >= 1 or host_hyphens >= 1 or feats_69["entropy_hostname"] >= 3.4) else 1.2
        elif feats_69["is_abused_paas_host"] and (num_kw >= 1 or feats_69["brand_impersonation_flag"] or feats_69["has_random_hash_filename"]):
            log_odds += 1.5
        if feats_69["is_suspicious_tld"]:
            log_odds += 1.7 if num_kw >= 1 else 1.0
        if num_kw >= 2:
            log_odds += 1.2
        elif host_kw >= 1 and host_hyphens >= 1:
            log_odds += 2.1
        if host_digits >= 2 and not (feats_69["is_abused_paas_host"] and not is_high_risk_paas and num_kw == 0):
            log_odds += 1.5
        if host_hyphens >= 2 and (num_kw >= 1 or feats_69["num_digits"] >= 2) and not (feats_69["is_abused_paas_host"] and not is_high_risk_paas and num_kw == 0):
            log_odds += 0.9
        if feats_69["num_subdomains"] >= 3:
            log_odds += 0.8

        # Clean-structure guard using 69-feature signals
        is_clean_structure = (
            not feats_69["is_executable_drop"]
            and not feats_69["brand_impersonation_flag"]
            and not feats_69["is_ip_address"]
            and not feats_69["is_punycode"]
            and feats_69["homoglyph_count"] == 0
            and not feats_69["has_userinfo_at_obfuscation"]
            and not feats_69["has_encoded_payload"]
            and not feats_69["has_port_obfuscation"]
            and not feats_69["has_double_extension_or_script"]
            and not feats_69["consonant_cluster_anomaly"]
            and not feats_69["is_abused_dynamic_host"]
            and not is_high_risk_paas
            and not feats_69["is_suspicious_tld"]
            and num_kw == 0
            and host_digits == 0
            and (host_hyphens == 0 or (feats_69["is_abused_paas_host"] and not is_high_risk_paas))
            and feats_69["num_subdomains"] <= 1
            and not is_input_shortener
            and not feats_69["is_known_shortener"]
            and not adv_feats["protocol_downgrade_flag"]
            and not offline_redirect.get("has_redirect_param")
        )
        if is_clean_structure and not feats_69["is_http_non_ssl"] and raw_prob < 0.96:
            log_odds -= 2.5
        elif is_clean_structure and feats_69["is_http_non_ssl"] and feats_69["path_length"] >= 5 and raw_prob < 0.94:
            log_odds -= 1.4

        entropy_val = float(feats_69["entropy_url"])
        url_len = float(feats_69["url_length"])
        log_odds += (entropy_val - 3.8) * 0.22
        log_odds += max(0.0, url_len - 45.0) * 0.006

        if feats_69["is_http_non_ssl"] and (
            num_kw >= 1
            or feats_69["is_suspicious_tld"]
            or feats_69["brand_impersonation_flag"]
            or feats_69["is_ip_address"]
            or host_digits >= 2
            or host_hyphens >= 1
            or feats_69["consonant_cluster_anomaly"]
            or feats_69["is_abused_dynamic_host"]
            or is_high_risk_paas
        ):
            log_odds += 0.45

        if offline_redirect.get("has_redirect_param") and effective_url != url_clean:
            orig_prob, _, _, _, _ = self._score_single_url(canonicalize_url_for_comparison(url_clean) or url_clean)
            if orig_prob > 0.4:
                log_odds += 0.5

        if is_input_shortener and not used_resolved_target:
            has_overt = bool(
                feats_69["is_executable_drop"]
                or feats_69["brand_impersonation_flag"]
                or feats_69["is_ip_address"]
                or feats_69["is_punycode"]
                or feats_69["homoglyph_count"] > 0
                or feats_69["has_userinfo_at_obfuscation"]
            )
            log_odds = max(log_odds + 1.1, -0.32) if has_overt else float(np.clip(log_odds, -0.32, 0.32))
        elif is_input_shortener and used_resolved_target:
            if log_odds > -0.85:
                log_odds += 0.15

        msg_feats = extract_message_features(message_text)
        if msg_feats["has_message_context"] == 1:
            log_odds += float(msg_feats.get("composite_message_risk", 0.0)) * 1.5

        calibrated_raw = 1.0 / (1.0 + np.exp(-log_odds))

        is_official_target = any(host_lower == d or host_lower.endswith(f".{d}") for d in OFFICIAL_MAJOR_DOMAINS)
        if (
            is_official_target
            and feats_69["is_punycode"] == 0
            and feats_69["homoglyph_count"] == 0
            and feats_69["has_userinfo_at_obfuscation"] == 0
            and adv_feats["protocol_downgrade_flag"] == 0
            and feats_69["is_executable_drop"] == 0
            and not offline_redirect.get("has_redirect_param")
        ):
            calibrated_raw = 0.01

        calibrated_prob = round(float(np.clip(calibrated_raw, 0.01, 0.972)), 4)
        risk_percentage = round(calibrated_prob * 100.0, 1)
        benign_prob = round(1.0 - calibrated_prob, 4)
        benign_percentage = round(100.0 - risk_percentage, 1)

        # 4. Conformal Prediction Set
        conformal_set = []
        if (1.0 - benign_prob) <= self.q_hat:
            conformal_set.append("Legitimate")
        if (1.0 - calibrated_prob) <= self.q_hat:
            conformal_set.append("Malicious")
        if not conformal_set:
            conformal_set = ["Malicious"] if calibrated_prob >= 0.5 else ["Legitimate"]

        # 5. Classification Decision & Uncertainty Status
        if len(conformal_set) > 1:
            classification = "uncertain"
            uncertainty_status = "high"
            prediction_confidence = "low"
        elif "Malicious" in conformal_set and risk_percentage >= 65.0:
            classification = "malicious"
            uncertainty_status = "low"
            prediction_confidence = "high" if risk_percentage >= 80.0 else "medium"
        elif "Legitimate" in conformal_set and risk_percentage <= 35.0:
            classification = "legitimate"
            uncertainty_status = "low"
            prediction_confidence = "high" if risk_percentage <= 20.0 else "medium"
        else:
            classification = "uncertain"
            uncertainty_status = "medium"
            prediction_confidence = "medium"

        # 6. Out of distribution check
        is_ood = bool(
            feats_69["url_length"] > 250
            or feats_69["entropy_url"] > 5.5
            or (is_input_shortener and not used_resolved_target)
        )

        # 7. Top reasons (Explainable AI)
        top_reasons = generate_local_explanation(
            canonical_target,
            risk_percentage,
            advanced_feats=adv_feats,
            redirect_info=resolved_redirect,
        )

        modalities = ["url", "feature_extractor_69"]
        if used_resolved_target:
            modalities.append("redirect_resolution")
        if msg_feats["has_message_context"] == 1:
            modalities.append("message_context")

        processing_time_ms = round((time.perf_counter() - t_start) * 1000, 3)

        return {
            "url": url_clean,
            "effective_url": canonical_target,
            "classification": classification,
            "url_status": status_gate["url_status"] if status_gate else "active",
            "is_expired": False,
            "should_pass_to_model": True,
            "malicious_probability": calibrated_prob,
            "benign_probability": benign_prob,
            "risk_percentage": risk_percentage,
            "benign_percentage": benign_percentage,
            "prediction_confidence": prediction_confidence,
            "conformal_prediction_set": [c.lower() for c in conformal_set],
            "uncertainty_status": uncertainty_status,
            "out_of_distribution": is_ood,
            "available_modalities": modalities,
            "top_reasons": top_reasons,
            "top_risk_factors": top_reasons,
            "processing_time_ms": processing_time_ms,
            "redirect_info": resolved_redirect,
            "features_69": feats_69,
            "n_features_extracted": len(FEATURE_NAMES_69),
            "extractor_metadata": ext_meta,
            "advanced_features": adv_feats,
            "feature_summary": {
                "length": feats_69["url_length"],
                "entropy": feats_69["entropy_url"],
                "is_ip": bool(feats_69["is_ip_address"]),
                "is_punycode": bool(feats_69["is_punycode"]),
                "is_shortener": bool(is_input_shortener or feats_69["is_known_shortener"]),
                "shortener_resolved": used_resolved_target,
                "impersonated_brand": ext_meta.get("impersonated_brand"),
                "char_ml_probability": round(char_prob, 4),
                "student_tree_probability": round(tree_prob, 4),
            },
            "model_version": self.version,
        }


# Alias for backward compatibility
MobiURLGuardInferenceEngine = URLThreatDetectionInferenceEngine
