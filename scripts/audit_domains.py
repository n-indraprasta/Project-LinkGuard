"""Audit URL dataset domain grouping and domain-disjoint split leakage."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from app.core.psl import snapshot_info  # noqa: E402
from app.core.url_validator import registrable_domain  # noqa: E402
from app.ml.train import _split_indices  # noqa: E402

DEFAULT_DATASET = ROOT / "data" / "processed" / "url_dataset.csv"
DEFAULT_OUTPUT = ROOT / "data" / "processed" / "domain_audit.json"


def _plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if hasattr(value, "item"):
        return value.item()
    return value


def _load_dataset(path: Path) -> pd.DataFrame:
    frame = pd.read_csv(path, usecols=["url", "label", "domain"])
    frame = frame.dropna(subset=["url", "label"]).copy()
    frame["url"] = frame["url"].astype(str).str.strip()
    frame["label"] = frame["label"].astype(int)
    frame["domain"] = frame["domain"].fillna("").astype(str)
    return frame


def _resolve_domain(url: str) -> str:
    try:
        return registrable_domain(urlsplit(str(url)).hostname or "")
    except Exception:
        return ""


def _conflict_summary(frame: pd.DataFrame) -> tuple[int, int, list[dict[str, Any]]]:
    grouped = frame.groupby("domain")["label"].nunique()
    conflict_domains = sorted(grouped[grouped > 1].index.tolist())
    conflict_rows = int(frame["domain"].isin(conflict_domains).sum())
    examples: list[dict[str, Any]] = []
    for domain in conflict_domains[:10]:
        subset = frame[frame["domain"] == domain]
        examples.append(
            {
                "domain": domain,
                "rows": int(len(subset)),
                "labels": {
                    str(label): int(count)
                    for label, count in subset["label"].value_counts().items()
                },
            }
        )
    return len(conflict_domains), conflict_rows, examples


def _split_summary(
    frame: pd.DataFrame, test_size: float, seed: int
) -> dict[str, Any]:
    split_frame = frame[["url", "label", "domain"]].copy()
    train_idx, test_idx, strategy = _split_indices(
        split_frame, test_size, seed, "group"
    )
    train = split_frame.iloc[train_idx]
    test = split_frame.iloc[test_idx]
    return {
        "strategy": strategy,
        "test_size": test_size,
        "seed": seed,
        "train_rows": int(len(train)),
        "test_rows": int(len(test)),
        "domain_overlap": len(set(train["domain"]) & set(test["domain"])),
        "url_overlap": len(set(train["url"]) & set(test["url"])),
        "train_labels": {
            str(label): int(count)
            for label, count in train["label"].value_counts().items()
        },
        "test_labels": {
            str(label): int(count)
            for label, count in test["label"].value_counts().items()
        },
    }


def audit_dataset(
    dataset_path: Path = DEFAULT_DATASET,
    compare_path: Path | None = None,
    output_path: Path = DEFAULT_OUTPUT,
    test_size: float = 0.2,
    seed: int = 42,
) -> dict[str, Any]:
    frame = _load_dataset(dataset_path)
    frame["resolved_domain"] = [_resolve_domain(url) for url in frame["url"]]

    mismatch = frame["domain"] != frame["resolved_domain"]
    conflict_domains, conflict_rows, conflict_examples = _conflict_summary(frame)

    report: dict[str, Any] = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "path": str(dataset_path),
            "rows": int(len(frame)),
            "unique_urls": int(frame["url"].nunique()),
            "unique_domains": int(frame["domain"].nunique()),
            "legitimate_rows": int((frame["label"] == 0).sum()),
            "phishing_rows": int((frame["label"] == 1).sum()),
        },
        "psl": snapshot_info(),
        "resolver": {
            "mismatched_rows": int(mismatch.sum()),
            "mismatched_domains": int(frame.loc[mismatch, "domain"].nunique()),
            "examples": frame.loc[
                mismatch, ["url", "domain", "resolved_domain"]
            ].head(10).to_dict("records"),
        },
        "label_conflicts": {
            "domains": conflict_domains,
            "rows": conflict_rows,
            "examples": conflict_examples,
        },
        "group_split": _split_summary(frame, test_size, seed),
    }

    if compare_path is not None:
        old = _load_dataset(compare_path)
        old["resolved_domain"] = [_resolve_domain(url) for url in old["url"]]
        old_conflict_domains, old_conflict_rows, _ = _conflict_summary(old)
        merged = (
            frame[["url", "domain"]]
            .rename(columns={"domain": "new_domain"})
            .merge(
                old[["url", "domain"]].rename(columns={"domain": "old_domain"}),
                on="url",
                how="inner",
            )
        )
        changed = merged[merged["new_domain"] != merged["old_domain"]]
        old_mismatch = old["domain"] != old["resolved_domain"]
        report["comparison"] = {
            "path": str(compare_path),
            "rows": int(len(old)),
            "unique_domains": int(old["domain"].nunique()),
            "label_conflict_domains": old_conflict_domains,
            "label_conflict_rows": old_conflict_rows,
            "resolver_mismatched_rows": int(old_mismatch.sum()),
            "matched_urls": int(len(merged)),
            "changed_rows": int(len(changed)),
            "changed_old_domains": int(changed["old_domain"].nunique()),
            "examples": changed.head(10).to_dict("records"),
        }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, default=_plain)
        handle.write("\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit domain grouping and split leakage")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--compare", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    report = audit_dataset(
        dataset_path=args.dataset,
        compare_path=args.compare,
        output_path=args.output,
        test_size=args.test_size,
        seed=args.seed,
    )

    dataset = report["dataset"]
    conflicts = report["label_conflicts"]
    resolver = report["resolver"]
    split = report["group_split"]
    print(f"Rows: {dataset['rows']}")
    print(f"Unique domains: {dataset['unique_domains']}")
    print(
        "Label conflicts: "
        f"{conflicts['domains']} domains / {conflicts['rows']} rows"
    )
    print(
        "Resolver mismatches: "
        f"{resolver['mismatched_rows']} rows / {resolver['mismatched_domains']} domains"
    )
    print(
        f"Group split ({split['strategy']}): "
        f"train={split['train_rows']} test={split['test_rows']} "
        f"domain_overlap={split['domain_overlap']} url_overlap={split['url_overlap']}"
    )
    if "comparison" in report:
        comparison = report["comparison"]
        print(
            "Before: "
            f"{comparison['unique_domains']} domains, "
            f"{comparison['label_conflict_domains']} conflict domains / "
            f"{comparison['label_conflict_rows']} rows, "
            f"{comparison['resolver_mismatched_rows']} resolver mismatches"
        )
        print(
            "Changed: "
            f"{comparison['changed_rows']} rows / "
            f"{comparison['changed_old_domains']} old domains"
        )
    print(f"Saved audit to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
