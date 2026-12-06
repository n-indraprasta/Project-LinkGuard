"""Build a provider-aware balanced dataset without touching the source CSV."""

from __future__ import annotations

import argparse
import hashlib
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

from app.ml.datasets.providers import (  # noqa: E402
    PROVIDER_GROUP_VERSION,
    provider_for_domain,
)
from app.ml.train import _split_indices  # noqa: E402

DEFAULT_SOURCE = ROOT / "data" / "processed" / "url_dataset.csv"
DEFAULT_POLICY = ROOT / "app" / "ml" / "datasets" / "conflict_policy.json"
DEFAULT_OUTPUT = ROOT / "data" / "processed" / "url_dataset_balanced.csv"
DEFAULT_METADATA = ROOT / "data" / "processed" / "dataset_metadata_balanced.json"
DEFAULT_AUDIT = ROOT / "data" / "processed" / "balancing_audit.json"
DEFAULT_HASH_SALT = "linkguard-stage2d-v1"
DEFAULT_EXPECTED_PHISH = 55_333


def _plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if hasattr(value, "item"):
        return value.item()
    return value


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _load_dataset(path: Path, hash_salt: str) -> pd.DataFrame:
    frame = pd.read_csv(path, usecols=["url", "label", "domain"])
    frame = frame.dropna(subset=["url", "label", "domain"]).copy()
    frame["url"] = frame["url"].astype(str).str.strip()
    frame["label"] = frame["label"].astype(int)
    frame["domain"] = frame["domain"].astype(str).str.strip()
    if frame["url"].duplicated().any():
        raise ValueError("Source dataset contains duplicate URLs.")

    frame["_hash"] = [_sha256(f"{hash_salt}|{url}") for url in frame["url"]]
    frame["host"] = [urlsplit(url).hostname or "" for url in frame["url"]]
    frame["path"] = [urlsplit(url).path or "/" for url in frame["url"]]
    frame["query"] = [urlsplit(url).query for url in frame["url"]]
    frame["scheme"] = [urlsplit(url).scheme for url in frame["url"]]
    frame["root"] = frame["path"].isin(["", "/"])
    frame["has_query"] = frame["query"] != ""
    frame["www"] = frame["host"].str.startswith("www.")
    frame["provider"] = frame["domain"].map(provider_for_domain)
    return frame


def _load_policy(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        policy = json.load(handle)
    if not isinstance(policy.get("remove_phishing_urls"), list):
        raise ValueError("Policy is missing remove_phishing_urls.")
    return policy


def _validate_policy(
    frame: pd.DataFrame, policy: dict[str, Any]
) -> tuple[list[int], dict[str, int]]:
    items = policy["remove_phishing_urls"]
    expected = int(policy.get("expected_removed_urls", len(items)))
    if len(items) != expected:
        raise ValueError(
            f"Policy declares {expected} removals but lists {len(items)}."
        )

    remove_indices: list[int] = []
    removed_labels = {"0": 0, "1": 0}
    seen: set[str] = set()
    for item in items:
        url = str(item.get("url", ""))
        domain = item.get("domain")
        if not url or url in seen:
            raise ValueError(f"Missing or duplicate policy URL: {url!r}")
        seen.add(url)

        matches = frame[frame["url"] == url]
        if len(matches) != 1:
            raise ValueError(
                f"Policy URL must match exactly one dataset row: {url!r} "
                f"(matches={len(matches)})"
            )
        row = matches.iloc[0]
        if int(row["label"]) != 1:
            raise ValueError(f"Policy URL is not labeled phishing: {url!r}")
        if domain and str(row["domain"]) != str(domain):
            raise ValueError(
                f"Policy domain mismatch for {url!r}: "
                f"expected {domain!r}, found {row['domain']!r}"
            )
        remove_indices.append(int(matches.index[0]))
        removed_labels["1"] += 1

    if len(remove_indices) != expected:
        raise ValueError(
            f"Validated {len(remove_indices)} removals, expected {expected}."
        )
    return remove_indices, removed_labels


def _allocate(counts: dict[int, int], cap: int) -> dict[int, int]:
    total = sum(counts.values())
    if total <= cap:
        return {int(label): int(count) for label, count in counts.items()}

    labels = list(counts)
    if cap < len(labels):
        chosen = sorted(labels, key=lambda label: counts[label], reverse=True)[:cap]
        return {int(label): 1 for label in chosen}

    base = {int(label): 1 for label in labels}
    remaining = cap - len(labels)
    quotas = {
        label: remaining * counts[label] / total for label in labels
    }
    floors = {label: int(quotas[label]) for label in labels}
    left = remaining - sum(floors.values())
    order = sorted(
        labels,
        key=lambda label: (quotas[label] - floors[label], counts[label]),
        reverse=True,
    )
    for label in order[:left]:
        floors[label] += 1
    return {int(label): base[label] + floors[label] for label in labels}


def _select_hashed(subset: pd.DataFrame, cap: int) -> pd.DataFrame:
    counts = subset["label"].value_counts().to_dict()
    allocation = _allocate(counts, cap)
    ordered = subset.sort_values("_hash")
    parts = [
        ordered[ordered["label"] == label].head(keep)
        for label, keep in allocation.items()
    ]
    return pd.concat(parts) if parts else ordered.head(0)


def _cap_groups(frame: pd.DataFrame, column: str, cap: int) -> pd.DataFrame:
    if frame.empty:
        return frame
    sizes = frame.groupby(column).size()
    oversized = sizes[sizes > cap].index
    parts = [frame[~frame[column].isin(oversized)]]
    for key in oversized:
        parts.append(_select_hashed(frame[frame[column] == key], cap))
    return pd.concat(parts).sort_index()


def _cap_provider(frame: pd.DataFrame, cap: int) -> pd.DataFrame:
    if frame.empty:
        return frame
    provider_mask = frame["provider"] != ""
    provider_rows = frame[provider_mask]
    sizes = provider_rows.groupby(["provider", "label"]).size()
    oversized = [tuple(key) for key in sizes[sizes > cap].index]
    oversized_set = set(oversized)

    kept = provider_rows[
        [
            (provider, label) not in oversized_set
            for provider, label in zip(
                provider_rows["provider"], provider_rows["label"]
            )
        ]
    ]
    parts = [frame[~provider_mask], kept]
    for provider, label in oversized:
        subset = provider_rows[
            (provider_rows["provider"] == provider)
            & (provider_rows["label"] == label)
        ]
        parts.append(subset.sort_values("_hash").head(cap))
    return pd.concat(parts).sort_index()


def _shape(frame: pd.DataFrame) -> dict[str, Any]:
    rows = len(frame)
    if rows == 0:
        return {"rows": 0}
    return {
        "rows": int(rows),
        "root": int(frame["root"].sum()),
        "path": int((~frame["root"]).sum()),
        "query": int(frame["has_query"].sum()),
        "http": int((frame["scheme"] == "http").sum()),
        "https": int((frame["scheme"] == "https").sum()),
        "www": int(frame["www"].sum()),
        "root_pct": round(100 * frame["root"].mean(), 2),
        "path_pct": round(100 * (~frame["root"]).mean(), 2),
        "query_pct": round(100 * frame["has_query"].mean(), 2),
        "http_pct": round(100 * (frame["scheme"] == "http").mean(), 2),
        "https_pct": round(100 * (frame["scheme"] == "https").mean(), 2),
        "www_pct": round(100 * frame["www"].mean(), 2),
    }


def _conflicts(frame: pd.DataFrame) -> dict[str, Any]:
    grouped = frame.groupby("domain")["label"].nunique()
    conflict_domains = sorted(grouped[grouped > 1].index.tolist())
    rows = int(frame["domain"].isin(conflict_domains).sum())
    examples = []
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
    return {
        "domains": len(conflict_domains),
        "rows": rows,
        "examples": examples,
    }


def _split_audit(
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


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, default=_plain)
        handle.write("\n")


def _counts(frame: pd.DataFrame) -> dict[str, int]:
    return {
        "legitimate": int((frame["label"] == 0).sum()),
        "phishing": int((frame["label"] == 1).sum()),
        "total": int(len(frame)),
    }


def balance_dataset(
    source_path: Path = DEFAULT_SOURCE,
    policy_path: Path = DEFAULT_POLICY,
    output_path: Path = DEFAULT_OUTPUT,
    metadata_path: Path = DEFAULT_METADATA,
    audit_path: Path = DEFAULT_AUDIT,
    hash_salt: str = DEFAULT_HASH_SALT,
    expected_phish: int = DEFAULT_EXPECTED_PHISH,
    test_size: float = 0.2,
    seed: int = 42,
) -> dict[str, Any]:
    source = source_path.resolve()
    if output_path.resolve() == source:
        raise ValueError("Refusing to overwrite the source dataset.")

    frame = _load_dataset(source, hash_salt)
    policy = _load_policy(policy_path)
    remove_indices, removed_labels = _validate_policy(frame, policy)
    working = frame.drop(index=remove_indices)

    non_provider = working[working["provider"] == ""]
    provider_rows = working[working["provider"] != ""]

    non_provider = _cap_groups(non_provider, "host", 5)
    non_provider = _cap_groups(non_provider, "domain", 50)
    provider_rows = _cap_provider(provider_rows, 500)
    capped = pd.concat([non_provider, provider_rows]).sort_index()

    actual_phish = int((capped["label"] == 1).sum())
    if actual_phish != expected_phish:
        raise RuntimeError(
            "Aborting without writing outputs: actual phishing count "
            f"{actual_phish} != expected {expected_phish}."
        )

    legitimate = capped[capped["label"] == 0]
    if len(legitimate) < expected_phish:
        raise RuntimeError(
            f"Not enough legitimate rows: {len(legitimate)} < {expected_phish}."
        )
    if len(legitimate) > expected_phish:
        legitimate = legitimate.sort_values("_hash").head(expected_phish)
    phishing = capped[capped["label"] == 1]
    balanced = pd.concat([legitimate, phishing]).sort_index()

    final_counts = _counts(balanced)
    if final_counts["legitimate"] != expected_phish:
        raise RuntimeError("Legitimate downsampling did not reach the target.")
    if final_counts["phishing"] != expected_phish:
        raise RuntimeError("Phishing count changed during downsampling.")

    conflicts = _conflicts(balanced)
    audit = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "source_dataset": str(source),
        "policy": {
            "path": str(policy_path.resolve()),
            "version": policy.get("policy_version"),
            "removed_rows": len(remove_indices),
            "removed_labels": removed_labels,
        },
        "hash_salt": hash_salt,
        "caps": {
            "non_provider_host": 5,
            "non_provider_domain": 50,
            "provider_per_class": 500,
        },
        "counts": {
            "source": _counts(frame),
            "after_policy_removal": _counts(working),
            "after_caps": _counts(capped),
            "final": final_counts,
        },
        "expected_phish": expected_phish,
        "actual_phish_before_downsample": actual_phish,
        "conflicts": conflicts,
        "shape": {
            "all": _shape(balanced),
            "legitimate": _shape(balanced[balanced["label"] == 0]),
            "phishing": _shape(balanced[balanced["label"] == 1]),
        },
        "group_split": _split_audit(balanced, test_size, seed),
    }

    metadata = {
        "stage": "2D",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_dataset": str(source),
        "output_dataset": str(output_path.resolve()),
        "policy_path": str(policy_path.resolve()),
        "policy_version": policy.get("policy_version"),
        "provider_group_version": PROVIDER_GROUP_VERSION,
        "hash_salt": hash_salt,
        "caps": audit["caps"],
        "counts": audit["counts"],
        "expected_phish": expected_phish,
        "actual_phish_before_downsample": actual_phish,
        "class_distribution": {
            "legitimate": final_counts["legitimate"],
            "phishing": final_counts["phishing"],
        },
        "conflict_summary": {
            "domains": conflicts["domains"],
            "rows": conflicts["rows"],
        },
        "shape": audit["shape"],
        "group_split": audit["group_split"],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    balanced[["url", "label", "domain"]].to_csv(output_path, index=False)
    _write_json(metadata_path, metadata)
    _write_json(audit_path, audit)
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a provider-aware balanced URL dataset"
    )
    parser.add_argument("--dataset", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--audit", type=Path, default=DEFAULT_AUDIT)
    parser.add_argument("--hash-salt", default=DEFAULT_HASH_SALT)
    parser.add_argument(
        "--expected-phish", type=int, default=DEFAULT_EXPECTED_PHISH
    )
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    metadata = balance_dataset(
        source_path=args.dataset,
        policy_path=args.policy,
        output_path=args.output,
        metadata_path=args.metadata,
        audit_path=args.audit,
        hash_salt=args.hash_salt,
        expected_phish=args.expected_phish,
        test_size=args.test_size,
        seed=args.seed,
    )
    counts = metadata["class_distribution"]
    conflicts = metadata["conflict_summary"]
    split = metadata["group_split"]
    print(
        f"Saved {counts['legitimate']} legitimate + {counts['phishing']} phishing "
        f"= {counts['legitimate'] + counts['phishing']} rows to {args.output}"
    )
    print(
        f"Residual conflicts: {conflicts['domains']} domains / "
        f"{conflicts['rows']} rows"
    )
    print(
        f"Group split ({split['strategy']}): train={split['train_rows']} "
        f"test={split['test_rows']} domain_overlap={split['domain_overlap']} "
        f"url_overlap={split['url_overlap']}"
    )
    print(f"Saved metadata to {args.metadata}")
    print(f"Saved audit to {args.audit}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
