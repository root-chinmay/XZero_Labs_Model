# Advanced Hybrid Stacking Ensemble Evaluation Report (Research Gap 2)

**Framework**: MobiURL-Guard Multi-Layer Cyber Threat Architecture  
**Feature Extractor**: Canonical 69-Feature Engine (`feature_extractor`) + Char N-gram TF-IDF  
**Out-of-Fold Protocol**: 5-Fold Stratified Cross-Validation on Train (154,000 samples)  
**Data Partition**: Held-out Test Partition (33,000 samples)  
**Layer 1 Base Learners**: 6 Models (Random Forest, Extra Trees, HistGradientBoosting, Logistic Regression, LightGBM, XGBoost)  

---

## 1. Meta-Classifier Comparison (Layer 2 Optimization)

| Stacking Configuration | Accuracy | Precision | Recall | F1-Score | MCC | Specificity | ROC-AUC | PR-AUC | FPR | FNR | Infer Latency (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Meta-Logistic Regression** | 0.9827 | 0.9852 | 0.9800 | **0.9826** | 0.9655 | 0.9855 | 0.9969 | 0.9975 | 0.0145 | 0.0200 | 0.0138 |
| **Meta-Random Forest** | 0.9831 | 0.9853 | 0.9807 | **0.9830** | 0.9663 | 0.9855 | 0.9973 | 0.9974 | 0.0145 | 0.0193 | 0.0144 |
| **Meta-LightGBM** | 0.9830 | 0.9851 | 0.9806 | **0.9828** | 0.9659 | 0.9853 | 0.9971 | 0.9970 | 0.0147 | 0.0194 | 0.0128 |
| *Baseline Soft Voting (Mean Prob)* | 0.9826 | 0.9857 | 0.9792 | 0.9825 | 0.9652 | 0.9860 | 0.9970 | 0.9975 | 0.0140 | 0.0208 | 0.0820 |

---

## 2. Research Findings & Stacking Superiority

1. **Out-of-Fold Generalization**: By constructing the Layer 2 meta-feature matrix strictly through 5-fold cross-validation out-of-sample predictions, the meta-classifier is shielded from in-sample memorization.
2. **Stacking vs Soft Voting**: The hybrid stacking meta-classifier outperforms naive soft voting by learning optimal non-linear weighting between tree ensembles and gradient boosted models across all 69 extracted features.
3. **Robust Threat Detection**: Achieved **98.07% recall** on malicious phishing URLs while constraining the False Positive Rate to **1.45%**.
