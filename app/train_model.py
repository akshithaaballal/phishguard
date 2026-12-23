"""
PhishGuard — Model Training Script
===================================
Trains an XGBoost classifier on the real labelled URL dataset
(data/phishing_urls.csv — Web Page Phishing Detection Dataset,
Hannousse & Yahiouche 2021, mirrored via pirocheto/phishing-url).

Uses the exact same extract_features() extractor as inference (with
include_network=False to avoid live WHOIS/DNS leakage), splits train and
test sets by registered domain (GroupShuffleSplit + StratifiedGroupKFold),
and fits StandardScaler strictly on the training split.

Run once before starting the server:
    python -m app.train_model
"""

import json
import pathlib

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler

from app.features import ML_FEATURE_COLUMNS, extract_features, get_registered_domain

ROOT_DIR = pathlib.Path(__file__).parent.parent
DATA_PATH = ROOT_DIR / "data" / "phishing_urls.csv"
MODEL_DIR = pathlib.Path(__file__).parent / "model"
MODEL_DIR.mkdir(exist_ok=True)
MODEL_PATH = MODEL_DIR / "phishguard_model.joblib"
SCALER_PATH = MODEL_DIR / "scaler.joblib"
META_PATH = MODEL_DIR / "meta.json"


def _build_classifier() -> xgb.XGBClassifier:
    return xgb.XGBClassifier(
        n_estimators=400,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )


def _check_single_feature_leakage(X_df: pd.DataFrame, y: np.ndarray) -> dict[str, float]:
    """Compute symmetric AUC-ROC for each feature individually to check for trivial leakage."""
    aucs: dict[str, float] = {}
    for col in X_df.columns:
        raw_auc = roc_auc_score(y, X_df[col].values)
        aucs[col] = round(float(max(raw_auc, 1.0 - raw_auc)), 4)
    return aucs


def train():
    print("=" * 60)
    print("PhishGuard — Real Dataset Model Training")
    print("=" * 60)

    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found at {DATA_PATH}. Expected columns: url, label."
        )

    df = pd.read_csv(DATA_PATH)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset CSV must contain 'url' and 'label' columns.")

    raw_rows = len(df)
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset=["url"]).reset_index(drop=True)
    y = df["label"].astype(int).values
    print(f"Loaded {len(df)} unique URLs (from {raw_rows} rows).")
    print(f"Class balance: legitimate={int((y == 0).sum())}, phishing={int((y == 1).sum())}")

    # Extract static lexical features using the shared inference extractor
    feature_rows = [extract_features(u, include_network=False)[0] for u in df["url"]]
    groups = np.array([get_registered_domain(u) for u in df["url"]])
    X_df = pd.DataFrame(feature_rows)[ML_FEATURE_COLUMNS]
    X = X_df.values.astype(float)

    single_aucs = _check_single_feature_leakage(X_df, y)
    max_single_col = max(single_aucs, key=single_aucs.get)
    print(f"Max single-feature AUC: {max_single_col}={single_aucs[max_single_col]:.4f}")

    # Domain-grouped 80/20 split (no registered domain appears in both train and test)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(gss.split(X, y, groups))

    train_domains = set(groups[train_idx])
    test_domains = set(groups[test_idx])
    assert train_domains.isdisjoint(test_domains), "Domain leakage detected across split!"

    X_train_raw, X_test_raw = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train_raw)
    X_test = scaler.transform(X_test_raw)

    print(f"Train: {len(X_train)} URLs ({len(train_domains)} domains)")
    print(f"Test:  {len(X_test)} URLs ({len(test_domains)} domains)")

    model = _build_classifier()
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    auc = float(roc_auc_score(y_test, y_proba))
    precision = float(precision_score(y_test, y_pred))
    recall = float(recall_score(y_test, y_pred))
    f1 = float(f1_score(y_test, y_pred))
    accuracy = float(accuracy_score(y_test, y_pred))
    cm = confusion_matrix(y_test, y_pred).tolist()

    print(f"\n{'=' * 40}")
    print("Engine: xgboost")
    print(f"Held-out AUC-ROC:  {auc:.4f}")
    print(f"Precision:         {precision:.4f}")
    print(f"Recall:            {recall:.4f}")
    print(f"F1:                {f1:.4f}")
    print(f"Accuracy:          {accuracy:.4f}")
    print(f"Confusion Matrix:  {cm}")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    # 5-fold domain-grouped cross-validation (scaling fit strictly inside each fold)
    cv = StratifiedGroupKFold(n_splits=5)
    cv_aucs = []
    for f_tr, f_te in cv.split(X, y, groups):
        fold_scaler = StandardScaler()
        fold_model = _build_classifier()
        fold_model.fit(fold_scaler.fit_transform(X[f_tr]), y[f_tr])
        fold_proba = fold_model.predict_proba(fold_scaler.transform(X[f_te]))[:, 1]
        cv_aucs.append(float(roc_auc_score(y[f_te], fold_proba)))

    cv_mean = float(np.mean(cv_aucs))
    cv_std = float(np.std(cv_aucs))
    print(f"5-fold StratifiedGroupKFold AUC: {cv_mean:.4f} +- {cv_std:.4f}")

    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    meta = {
        "engine": "xgboost",
        "dataset": {
            "name": "Web Page Phishing Detection Dataset (Hannousse & Yahiouche, 2021)",
            "source": "data/phishing_urls.csv (mirrored from pirocheto/phishing-url)",
            "total_rows": int(len(df)),
            "unique_domains": int(len(set(groups))),
            "split_strategy": "GroupShuffleSplit by registered domain (80/20)",
        },
        "feature_columns": ML_FEATURE_COLUMNS,
        "n_train": int(len(X_train)),
        "n_test": int(len(X_test)),
        "n_train_domains": int(len(train_domains)),
        "n_test_domains": int(len(test_domains)),
        "auc_roc": round(auc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "confusion_matrix": {
            "labels": ["Legitimate (0)", "Phishing (1)"],
            "matrix": cm,
        },
        "cv_auc_mean": round(cv_mean, 4),
        "cv_auc_std": round(cv_std, 4),
        "max_single_feature_auc": {
            "feature": max_single_col,
            "auc": single_aucs[max_single_col],
        },
    }
    META_PATH.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"\nModel saved to {MODEL_PATH}")
    print(f"Scaler saved to {SCALER_PATH}")
    print(f"Metadata saved to {META_PATH}")
    return model, scaler, meta


if __name__ == "__main__":
    train()
