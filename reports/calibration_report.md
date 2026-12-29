# Probability Calibration & Reliability Report (Research Gap 5)

**Objective**: Convert decision tree scores into mathematically grounded, trustworthy risk probabilities (0% - 100%).  
**Protocol**: Non-parametric Isotonic Regression on dedicated held-out calibration partition (33,000 URLs, 69-feature student model).  

---

## 1. Calibration Metrics Comparison

| Calibration Metric | Uncalibrated Raw Model | Post-Hoc Isotonic Calibrated | Relative Improvement |
|---|---|---|---|
| **Expected Calibration Error (ECE)** | **0.0168** | **0.0019** | **88.7% reduction** |
| **Brier Score Loss** | **0.0287** | **0.0283** | **1.6% improvement** |

---

## 2. Reliability Diagram Binned Distribution (10 Bins)

| Bin Range | Mean Confidence | Empirical Accuracy | Samples Count | Reliability Gap |
|---|---|---|---|---|
| [0.0 - 0.1] | 0.0156 | 0.0152 | 15,248 | 0.0004 |
| [0.1 - 0.2] | 0.1429 | 0.0714 | 28 | 0.0715 |
| [0.2 - 0.3] | 0.2347 | 0.2228 | 1,113 | 0.0119 |
| [0.3 - 0.4] | 0.3500 | 0.3500 | 0 | 0.0000 |
| [0.4 - 0.5] | 0.4389 | 0.4198 | 243 | 0.0191 |
| [0.5 - 0.6] | 0.5561 | 0.6162 | 99 | 0.0601 |
| [0.6 - 0.7] | 0.6427 | 0.6419 | 296 | 0.0008 |
| [0.7 - 0.8] | 0.7449 | 0.7867 | 483 | 0.0418 |
| [0.8 - 0.9] | 0.8608 | 0.8692 | 260 | 0.0084 |
| [0.9 - 1.0] | 0.9826 | 0.9833 | 15,230 | 0.0007 |
