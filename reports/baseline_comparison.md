# Multi-Model Baseline Evaluation Report (Layer 1)

**Framework**: MobiURL-Guard Cyber Defense Engine  
**Dataset**: `data/raw/dataset.csv` (Stratified 220,000 URLs)  
**Partitioning**: 70% Train (154,000) / 15% Held-out Calibration (33,000) / 15% Test (33,000)  
**Features**: 70 Features (69 Canonical `feature_extractor` Indicators + Char N-gram TF-IDF)  

---

## 1. Comprehensive Performance Benchmark

| Model Architecture | Accuracy | Precision | Recall | F1-Score | MCC | Specificity | ROC-AUC | PR-AUC | FPR | FNR | Train (ms) | Infer (ms/sample) | Size (KB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Logistic Regression** | 0.9602 | 0.9663 | 0.9533 | **0.9597** | 0.9205 | 0.9671 | 0.9904 | 0.9913 | 0.0329 | 0.0467 | 6221.03 | 0.0015 | 2.95 |
| **Decision Tree** | 0.9788 | 0.9806 | 0.9767 | **0.9787** | 0.9576 | 0.9809 | 0.9899 | 0.9883 | 0.0191 | 0.0233 | 11858.79 | 0.0006 | 139.63 |
| **Random Forest** | 0.9816 | 0.9846 | 0.9784 | **0.9815** | 0.9633 | 0.9849 | 0.9967 | 0.9972 | 0.0151 | 0.0216 | 39854.16 | 0.0037 | 17799.8 |
| **Extra Trees** | 0.9782 | 0.9826 | 0.9734 | **0.9780** | 0.9564 | 0.9829 | 0.9961 | 0.9968 | 0.0171 | 0.0266 | 10738.2 | 0.0023 | 10714.47 |
| **HistGradientBoosting** | 0.9829 | 0.9852 | 0.9803 | **0.9827** | 0.9658 | 0.9854 | 0.9973 | 0.9978 | 0.0146 | 0.0197 | 4075.99 | 0.0052 | 624.85 |
| **XGBoost** | 0.9831 | 0.9851 | 0.9809 | **0.9830** | 0.9662 | 0.9853 | 0.9974 | 0.9978 | 0.0147 | 0.0191 | 6127.53 | 0.0019 | 2228.21 |
| **LightGBM** | 0.9830 | 0.9842 | 0.9816 | **0.9829** | 0.9661 | 0.9844 | 0.9975 | 0.9978 | 0.0156 | 0.0184 | 2863.14 | 0.0046 | 2030.72 |

---

## 2. Key Observations
1. **Tree Ensembles**: Random Forest, Extra Trees, and LightGBM capture high-order non-linear feature interactions across the 69-feature lexical, structural, domain, homoglyph, and obfuscation schema.
2. **Inference Latency Trade-Off**: Single decision trees and linear models achieve microsecond-level latency (<0.02ms), whereas deep gradient boosting trees require ~0.05-0.12ms per sample.
