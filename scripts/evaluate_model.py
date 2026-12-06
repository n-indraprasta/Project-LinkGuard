"""Evaluate the trained model and the full hybrid risk pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from app.config import get_settings  # noqa: E402
from app.core.features import analyze_url  # noqa: E402
from app.core.risk import (  # noqa: E402
    HTTP_PENALTY_POINTS,
    MAX_HEURISTIC_CONTRIBUTION,
    MAX_HEURISTIC_ONLY_SCORE,
    MODEL_WEIGHT,
    THREAT_INTEL_MIN_SCORE,
    assess_risk,
)
from app.ml.train import (  # noqa: E402
    _add_domains,
    _clean_training_frame,
    _split_indices,
)


def _binary_metrics(labels: pd.Series, predictions: pd.Series) -> dict[str, Any]:
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(
            precision_score(labels, predictions, zero_division=0)
        ),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "confusion_matrix": confusion_matrix(labels, predictions, labels=[0, 1]).tolist(),
        "confusion_matrix_labels": ["legitimate", "phishing"],
    }


def _end_to_end_metrics(
    results: pd.DataFrame, positive_mode: str
) -> dict[str, Any]:
    if positive_mode == "phishing":
        predictions = (results["classification"] == "phishing").astype(int)
    else:
        predictions = results["classification"].isin(
            ["suspicious", "phishing"]
        ).astype(int)

    metrics = _binary_metrics(results["label"], predictions)
    metrics["positive_mode"] = positive_mode
    metrics["by_scheme"] = {}
    for scheme in ("http", "https"):
        subset = results[results["scheme"] == scheme]
        if subset.empty:
            continue
        if positive_mode == "phishing":
            scheme_predictions = (
                subset["classification"] == "phishing"
            ).astype(int)
        else:
            scheme_predictions = subset["classification"].isin(
                ["suspicious", "phishing"]
            ).astype(int)
        scheme_metrics = _binary_metrics(subset["label"], scheme_predictions)
        scheme_metrics["rows"] = int(len(subset))
        scheme_metrics["phishing_rows"] = int(subset["label"].sum())
        metrics["by_scheme"][scheme] = scheme_metrics
    return metrics


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Evaluate LinkGuard on a held-out split")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT / "data" / "processed" / "url_dataset.csv",
    )
    parser.add_argument(
        "--model",
        type=Path,
        default=settings.model_path,
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "models" / "evaluation.json",
    )
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--split",
        choices=["group", "random"],
        default="group",
    )
    args = parser.parse_args(argv)

    frame = pd.read_csv(args.dataset)
    frame = _add_domains(_clean_training_frame(frame))
    train_idx, test_idx, strategy = _split_indices(
        frame, args.test_size, args.seed, args.split
    )
    test = frame.iloc[test_idx].reset_index(drop=True)

    artifact = joblib.load(args.model)
    pipeline = artifact["pipeline"] if isinstance(artifact, dict) else artifact
    probabilities = pipeline.predict_proba(test["url"])[:, 1]
    model_predictions = (probabilities >= 0.5).astype(int)
    model_metrics = _binary_metrics(test["label"], pd.Series(model_predictions))
    try:
        model_metrics["roc_auc"] = float(
            roc_auc_score(test["label"], probabilities)
        )
    except ValueError:
        model_metrics["roc_auc"] = None

    records = []
    for url, label, probability in zip(
        test["url"], test["label"], probabilities
    ):
        analysis = analyze_url(str(url))
        assessment = assess_risk(
            analysis,
            model_probability=float(probability),
            model_available=True,
            threat_intel=None,
            model_threshold=settings.model_probability_threshold,
        )
        records.append(
            {
                "label": int(label),
                "scheme": analysis.normalized.scheme,
                "probability": float(probability),
                "score": assessment.score,
                "level": assessment.level,
                "classification": assessment.classification,
            }
        )
    results = pd.DataFrame(records)

    evaluation = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": artifact.get("model_version") if isinstance(artifact, dict) else None,
        "dataset": {
            "path": str(args.dataset),
            "test_rows": int(len(test)),
            "train_rows": int(len(train_idx)),
            "split_strategy": strategy,
            "test_size": args.test_size,
            "seed": args.seed,
            "domain_disjoint": strategy == "group_domain",
        },
        "risk_rule": {
            "model_weight": MODEL_WEIGHT,
            "max_heuristic_contribution": MAX_HEURISTIC_CONTRIBUTION,
            "max_heuristic_only_score": MAX_HEURISTIC_ONLY_SCORE,
            "threat_intel_min_score": THREAT_INTEL_MIN_SCORE,
            "http_penalty_points": HTTP_PENALTY_POINTS,
            "phishing_score_threshold": 50,
        },
        "model": model_metrics,
        "end_to_end": {
            "phishing": _end_to_end_metrics(results, "phishing"),
            "suspicious_or_worse": _end_to_end_metrics(
                results, "suspicious_or_worse"
            ),
        },
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        json.dump(evaluation, handle, indent=2, sort_keys=False)
        handle.write("\n")

    print("=== Model-only evaluation ===")
    print(f"Accuracy : {model_metrics['accuracy']:.4f}")
    print(f"Precision: {model_metrics['precision']:.4f}")
    print(f"Recall   : {model_metrics['recall']:.4f}")
    print(f"F1-score : {model_metrics['f1']:.4f}")
    print("=== End-to-end (phishing) ===")
    e2e = evaluation["end_to_end"]["phishing"]
    print(f"Accuracy : {e2e['accuracy']:.4f}")
    print(f"Precision: {e2e['precision']:.4f}")
    print(f"Recall   : {e2e['recall']:.4f}")
    print(f"F1-score : {e2e['f1']:.4f}")
    print("=== End-to-end (suspicious or worse) ===")
    e2e_warn = evaluation["end_to_end"]["suspicious_or_worse"]
    print(f"Accuracy : {e2e_warn['accuracy']:.4f}")
    print(f"Precision: {e2e_warn['precision']:.4f}")
    print(f"Recall   : {e2e_warn['recall']:.4f}")
    print(f"F1-score : {e2e_warn['f1']:.4f}")
    print(f"Saved evaluation to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
