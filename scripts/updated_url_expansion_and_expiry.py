"""
Shlok's Task 1 & 2 Submission Script:
1. Expand shortened URLs using Python (`requests`, allow_redirects=False) without opening a browser.
2. Check if each URL is `active` or `expired` before passing to the model (adds `expired` output label).
3. Export test sample results (URL, expanded_url, active/expired) to reports/shlok_test_samples.csv.
"""

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from feature_extractor import extract_all_features, gate_url_before_model

TEST_URLS: list[str] = [
    "https://bit.ly/3xyz",
    "https://www.rmit.edu.au/",
    "https://httpbin.org/redirect-to?url=https%3A%2F%2Fexample.com%2F",
    "https://httpbin.org/status/404",
    "https://httpbin.org/status/410",
    "https://nonexistent-expired-domain-99887766.invalid/login",
    "https://www.python.org/",
]


def run_samples(output_csv: Path = Path("reports/shlok_test_samples.csv")) -> list[dict]:
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []

    for url in TEST_URLS:
        gate = gate_url_before_model(url, timeout=4.0)
        if gate["should_pass_to_model"]:
            # Only extract features / pass to model if URL is active
            extracted = extract_all_features(
                gate["expanded_url"],
                redirect_info={
                    "redirect_status": "resolved",
                    "final_url": gate["expanded_url"],
                    "hop_count": gate["hop_count"],
                    "cross_domain_redirects": 0,
                    "protocol_downgrade": False,
                    "error": None,
                },
            )
            feature_count = len(extracted["features"])
        else:
            feature_count = 0

        row = {
            "url": gate["original_url"],
            "expanded_url": gate["expanded_url"],
            "status": gate["url_status"],
            "output_label": gate["output_label"],
            "http_status": gate["http_status"] if gate["http_status"] is not None else "",
            "hop_count": gate["hop_count"],
            "passed_to_model": gate["should_pass_to_model"],
            "features_extracted": feature_count,
            "reason": gate["reason"],
        }
        results.append(row)

    with output_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    return results


if __name__ == "__main__":
    rows = run_samples()
    print(f"{'URL':<55} | {'STATUS':<10} | {'LABEL':<16} | {'EXPANDED URL'}")
    print("-" * 130)
    for r in rows:
        print(f"{r['url'][:54]:<55} | {r['status']:<10} | {r['output_label']:<16} | {r['expanded_url']}")
    print(f"\nSaved {len(rows)} test samples to reports/shlok_test_samples.csv")
