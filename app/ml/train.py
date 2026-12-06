"""Reproducible training pipeline for the LinkGuard URL Random Forest model."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from app.config import PROJECT_ROOT
from app.core.features import analyze_url
from app.logging_config import get_logger
from app.ml.datasets.prepare import (
    DEFAULT_METADATA,
    DEFAULT_OUTPUT,
    prepare_dataset,
)
from app.ml.features_transformer import (
    URLNumericFeatures,
    strip_scheme_for_tfidf,
)
from app.ml.model_loader import MODEL_ARTIFACT_VERSION

logger = get_logger("training")

DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "linkguard_url_rf.joblib"
DEFAULT_METRICS_PATH = PROJECT_ROOT / "models" / "metrics.json"
LABEL_LEGITIMATE = 0
LABEL_PHISHING = 1


@dataclass
class TrainingResult:
    artifact: dict[str, Any]
    model_path: Path
    metrics_path: Path


def _clean_training_frame(frame: pd.DataFrame) -> pd.DataFrame:
    if "url" not in frame.columns or "label" not in frame.columns:
        raise ValueError("Training data must contain 'url' and 'label' columns.")

    cleaned = frame[["url", "label"]].dropna().copy()
    cleaned["url"] = cleaned["url"].astype(str).str.strip()
    cleaned["label"] = cleaned["label"].astype(int)
    cleaned = cleaned[cleaned["url"] != ""]

    grouped = cleaned.groupby("url")["label"].nunique()
    conflicts = set(grouped[grouped > 1].index)
    if conflicts:
        cleaned = cleaned[~cleaned["url"].isin(conflicts)]

    cleaned = cleaned.drop_duplicates(subset=["url"], keep="first")
    if cleaned["label"].nunique() < 2:
        raise ValueError("Training data must contain both legitimate and phishing URLs.")
    return cleaned.reset_index(drop=True)


def _add_domains(frame: pd.DataFrame) -> pd.DataFrame:
    if "domain" in frame.columns:
        return frame
    domains: list[str] = []
    for url in frame["url"]:
        try:
            domains.append(analyze_url(str(url)).normalized.registrable_domain)
        except Exception:
            domains.append("")
    result = frame.copy()
    result["domain"] = domains
    return result


def _split_indices(
    frame: pd.DataFrame,
    test_size: float,
    seed: int,
    strategy: str,
) -> tuple[np.ndarray, np.ndarray, str]:
    labels = frame["label"].to_numpy()
    indices = np.arange(len(frame))

    if strategy == "group":
        groups = frame["domain"].fillna("").astype(str).to_numpy()
        splitter = GroupShuffleSplit(
            n_splits=1, test_size=test_size, random_state=seed
        )
        train_idx, test_idx = next(splitter.split(indices, labels, groups))
        if (
            len(np.unique(labels[train_idx])) < 2
            or len(np.unique(labels[test_idx])) < 2
        ):
            logger.warning(
                "Domain-group split produced a single-class split; "
                "falling back to a stratified random split."
            )
            strategy = "random"
        else:
            return train_idx, test_idx, "group_domain"

    train_idx, test_idx = train_test_split(
        indices,
        test_size=test_size,
        random_state=seed,
        stratify=labels,
    )
    return train_idx, test_idx, "stratified_random"


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    return value


def _top_features(pipeline: Pipeline, limit: int = 20) -> list[dict[str, Any]]:
    try:
        union: FeatureUnion = pipeline.named_steps["features"]
        classifier: RandomForestClassifier = pipeline.named_steps["classifier"]
        names = list(union.get_feature_names_out())
        importances = classifier.feature_importances_
        if len(names) != len(importances):
            return []
        pairs = sorted(
            zip(names, importances), key=lambda item: item[1], reverse=True
        )[:limit]
        result: list[dict[str, Any]] = []
        for name, importance in pairs:
            readable = name
            for prefix in ("tfidf__", "numeric__"):
                if readable.startswith(prefix):
                    readable = readable[len(prefix) :]
                    break
            result.append(
                {"feature": readable, "importance": round(float(importance), 6)}
            )
        return result
    except Exception as exc:  # feature importances are informative, not critical
        logger.warning("Could not compute feature importances: %s", type(exc).__name__)
        return []


def train_model(
    frame: pd.DataFrame,
    model_path: Path = DEFAULT_MODEL_PATH,
    metrics_path: Path = DEFAULT_METRICS_PATH,
    n_estimators: int = 300,
    max_features: int = 25_000,
    test_size: float = 0.2,
    seed: int = 42,
    split_strategy: str = "group",
    dataset_source: str = "prepared_dataset",
) -> TrainingResult:
    """Train, evaluate, and persist the URL Random Forest pipeline."""

    cleaned = _add_domains(_clean_training_frame(frame))
    train_idx, test_idx, actual_strategy = _split_indices(
        cleaned, test_size=test_size, seed=seed, strategy=split_strategy
    )

    train_frame = cleaned.iloc[train_idx].reset_index(drop=True)
    test_frame = cleaned.iloc[test_idx].reset_index(drop=True)

    train_urls = set(train_frame["url"])
    test_urls = set(test_frame["url"])
    duplicate_overlap = train_urls & test_urls
    if duplicate_overlap:
        raise RuntimeError(
            f"Duplicate URL leakage detected between train and test: {len(duplicate_overlap)}"
        )

    domain_overlap = 0
    if actual_strategy == "group_domain":
        domain_overlap = len(
            set(train_frame["domain"].fillna("")) & set(test_frame["domain"].fillna(""))
        )
        if domain_overlap:
            raise RuntimeError(
                f"Domain leakage detected between train and test: {domain_overlap}"
            )

    logger.info(
        "Training rows=%s test_rows=%s strategy=%s",
        len(train_frame),
        len(test_frame),
        actual_strategy,
    )

    pipeline = Pipeline(
        steps=[
            (
                "features",
                FeatureUnion(
                    transformer_list=[
                        (
                            "tfidf",
                            TfidfVectorizer(
                                analyzer="char",
                                ngram_range=(2, 5),
                                max_features=max_features,
                                min_df=3,
                                sublinear_tf=True,
                                lowercase=True,
                                preprocessor=strip_scheme_for_tfidf,
                            ),
                        ),
                        (
                            "numeric",
                            URLNumericFeatures(exclude_features=("has_https",)),
                        ),
                    ]
                ),
            ),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=n_estimators,
                    max_features="sqrt",
                    min_samples_leaf=2,
                    class_weight="balanced_subsample",
                    n_jobs=-1,
                    random_state=seed,
                ),
            ),
        ]
    )

    pipeline.fit(train_frame["url"], train_frame["label"])

    train_predictions = pipeline.predict(train_frame["url"])
    test_predictions = pipeline.predict(test_frame["url"])
    test_probabilities = pipeline.predict_proba(test_frame["url"])[:, 1]

    train_accuracy = float(accuracy_score(train_frame["label"], train_predictions))
    train_f1 = float(
        f1_score(train_frame["label"], train_predictions, pos_label=LABEL_PHISHING)
    )
    accuracy = float(accuracy_score(test_frame["label"], test_predictions))
    precision = float(
        precision_score(
            test_frame["label"], test_predictions, pos_label=LABEL_PHISHING, zero_division=0
        )
    )
    recall = float(
        recall_score(
            test_frame["label"], test_predictions, pos_label=LABEL_PHISHING, zero_division=0
        )
    )
    f1 = float(
        f1_score(
            test_frame["label"], test_predictions, pos_label=LABEL_PHISHING, zero_division=0
        )
    )
    roc_auc = None
    if test_frame["label"].nunique() == 2:
        roc_auc = float(roc_auc_score(test_frame["label"], test_probabilities))

    matrix = confusion_matrix(
        test_frame["label"], test_predictions, labels=[0, 1]
    )
    report = classification_report(
        test_frame["label"],
        test_predictions,
        labels=[0, 1],
        target_names=["legitimate", "phishing"],
        output_dict=True,
        zero_division=0,
    )

    trained_at = datetime.now(timezone.utc).isoformat()
    model_version = f"rf-url-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"

    metrics: dict[str, Any] = {
        "accuracy": round(accuracy, 6),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "confusion_matrix": matrix.tolist(),
        "confusion_matrix_labels": ["legitimate", "phishing"],
        "classification_report": _json_safe(report),
        "train_accuracy": round(train_accuracy, 6),
        "train_f1": round(train_f1, 6),
        "test_rows": int(len(test_frame)),
        "train_rows": int(len(train_frame)),
    }

    dataset_info: dict[str, Any] = {
        "source": dataset_source,
        "train_rows": int(len(train_frame)),
        "test_rows": int(len(test_frame)),
        "train_legitimate": int((train_frame["label"] == 0).sum()),
        "train_phishing": int((train_frame["label"] == 1).sum()),
        "test_legitimate": int((test_frame["label"] == 0).sum()),
        "test_phishing": int((test_frame["label"] == 1).sum()),
        "split_strategy": actual_strategy,
        "test_size": test_size,
        "seed": seed,
        "domain_disjoint": actual_strategy == "group_domain",
        "duplicate_urls_between_splits": len(duplicate_overlap),
        "domains_overlapping_between_splits": domain_overlap,
        "max_features_tfidf": max_features,
        "numeric_feature_count": len(
            URLNumericFeatures(exclude_features=("has_https",)).get_feature_names_out()
        ),
    }

    artifact: dict[str, Any] = {
        "artifact_version": MODEL_ARTIFACT_VERSION,
        "model_version": model_version,
        "trained_at": trained_at,
        "model_type": "RandomForestClassifier",
        "sklearn_version": sklearn.__version__,
        "pipeline": pipeline,
        "metrics": metrics,
        "dataset": dataset_info,
        "top_features": _top_features(pipeline),
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "notes": (
            "Trained on URL strings only. Evaluation uses a domain-disjoint split "
            "when possible to reduce domain leakage. Metrics reflect this dataset "
            "and are not a guarantee of real-world accuracy."
        ),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, model_path)
    with metrics_path.open("w", encoding="utf-8") as handle:
        json.dump(
            {key: value for key, value in artifact.items() if key != "pipeline"},
            handle,
            indent=2,
            default=_json_safe,
        )

    logger.info(
        "Saved model to %s (accuracy=%.4f precision=%.4f recall=%.4f f1=%.4f)",
        model_path,
        accuracy,
        precision,
        recall,
        f1,
    )
    return TrainingResult(artifact=artifact, model_path=model_path, metrics_path=metrics_path)


def _load_or_prepare_dataset(
    dataset_path: Path,
    max_per_class: int | None,
    seed: int,
    download: bool,
) -> tuple[pd.DataFrame, str]:
    if dataset_path.exists():
        frame = pd.read_csv(dataset_path)
        return frame, str(dataset_path)

    if dataset_path != DEFAULT_OUTPUT:
        raise FileNotFoundError(f"Prepared dataset not found at {dataset_path}")

    logger.info("Prepared dataset not found; preparing it now.")
    frame, report = prepare_dataset(
        output_csv=DEFAULT_OUTPUT,
        metadata_path=DEFAULT_METADATA,
        max_per_class=max_per_class,
        seed=seed,
        download=download,
    )
    return frame, f"{DATASET_URL_SOURCE} (prepared at {report.prepared_at})"


DATASET_URL_SOURCE = "PhiUSIIL Phishing URL Dataset (UCI 967)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train the LinkGuard URL model")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--model-output", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--metrics-output", type=Path, default=DEFAULT_METRICS_PATH)
    parser.add_argument("--trees", type=int, default=300)
    parser.add_argument("--max-features", type=int, default=25_000)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--split",
        choices=["group", "random"],
        default="group",
        help="group = domain-disjoint split (recommended)",
    )
    parser.add_argument(
        "--max-per-class",
        type=int,
        default=60_000,
        help="Used only if the processed dataset must be prepared (0 = no cap)",
    )
    parser.add_argument("--no-download", action="store_true")
    args = parser.parse_args(argv)

    frame, source = _load_or_prepare_dataset(
        args.dataset,
        max_per_class=args.max_per_class or None,
        seed=args.seed,
        download=not args.no_download,
    )

    result = train_model(
        frame,
        model_path=args.model_output,
        metrics_path=args.metrics_output,
        n_estimators=args.trees,
        max_features=args.max_features,
        test_size=args.test_size,
        seed=args.seed,
        split_strategy=args.split,
        dataset_source=source,
    )

    metrics = result.artifact["metrics"]
    print("\n=== LinkGuard URL model evaluation ===")
    print(f"Accuracy : {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall   : {metrics['recall']:.4f}")
    print(f"F1-score : {metrics['f1']:.4f}")
    if metrics["roc_auc"] is not None:
        print(f"ROC AUC  : {metrics['roc_auc']:.4f}")
    print("Confusion matrix [[TN, FP], [FN, TP]]:")
    for row in metrics["confusion_matrix"]:
        print(f"  {row}")
    print(f"\nModel saved to {result.model_path}")
    print(f"Metrics saved to {result.metrics_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
