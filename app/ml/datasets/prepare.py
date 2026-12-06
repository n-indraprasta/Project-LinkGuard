"""Prepare a deduplicated URL phishing dataset.

Default source: PhiUSIIL Phishing URL Dataset (UCI Machine Learning
Repository, dataset 967). In that dataset ``label == 1`` means legitimate and
``label == 0`` means phishing; this module converts the labels so that
``1 == phishing`` and ``0 == legitimate``.

The download is optional. If the CSV already exists locally it is used as-is.
Nothing is fabricated when the dataset is unavailable: preparation fails with
a clear error.
"""

from __future__ import annotations

import argparse
import json
import shutil
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import requests

from app.config import PROJECT_ROOT
from app.core.features import analyze_url
from app.core.psl import snapshot_info
from app.logging_config import get_logger

logger = get_logger("dataset")

DATASET_URL = (
    "https://archive.ics.uci.edu/static/public/967/"
    "phiusiil+phishing+url+dataset.zip"
)
DATASET_CSV_NAME = "PhiUSIIL_Phishing_URL_Dataset.csv"
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "raw"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "processed" / "url_dataset.csv"
DEFAULT_METADATA = PROJECT_ROOT / "data" / "processed" / "dataset_metadata.json"


@dataclass
class PreparationReport:
    source_rows: int = 0
    valid_rows: int = 0
    invalid_rows: int = 0
    duplicate_rows: int = 0
    conflicting_label_rows: int = 0
    legitimate_rows: int = 0
    phishing_rows: int = 0
    output_rows: int = 0
    max_per_class: int | None = None
    seed: int = 42
    source: str = DATASET_URL
    psl_source: str = ""
    psl_version: str = ""
    psl_commit: str = ""
    prepared_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _download(url: str, destination: Path, timeout: float = 120.0) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    logger.info("Downloading dataset from %s", url)
    with requests.get(url, stream=True, timeout=timeout) as response:
        response.raise_for_status()
        with destination.open("wb") as handle:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    handle.write(chunk)
    if destination.stat().st_size < 1_000_000:
        raise RuntimeError("Downloaded dataset is unexpectedly small.")


def ensure_raw_dataset(
    raw_dir: Path = DEFAULT_RAW_DIR,
    download: bool = True,
) -> Path:
    """Return the path to the raw CSV, downloading/extracting if needed."""

    csv_path = raw_dir / "phiusiil" / DATASET_CSV_NAME
    if csv_path.exists():
        return csv_path

    zip_path = raw_dir / "phiusiil.zip"
    if not zip_path.exists():
        if not download:
            raise FileNotFoundError(
                f"Dataset not found at {csv_path}. "
                "Run python scripts/prepare_dataset.py to download it."
            )
        _download(DATASET_URL, zip_path)

    if not zip_path.exists():
        raise FileNotFoundError(f"Dataset archive not found at {zip_path}.")

    extract_dir = raw_dir / "phiusiil"
    extract_dir.mkdir(parents=True, exist_ok=True)
    logger.info("Extracting dataset archive")
    with zipfile.ZipFile(zip_path) as archive:
        members = [
            name for name in archive.namelist() if name.lower().endswith(".csv")
        ]
        if not members:
            raise RuntimeError("The dataset archive does not contain a CSV file.")
        archive.extract(members[0], extract_dir)
        extracted = extract_dir / members[0]
        if extracted != csv_path:
            shutil.move(str(extracted), str(csv_path))

    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset CSV not found at {csv_path}.")
    return csv_path


def load_raw_dataset(
    csv_path: Path,
    label_one_is_legitimate: bool = True,
) -> pd.DataFrame:
    """Load raw URL/label pairs and normalize labels to 1=phishing."""

    frame = pd.read_csv(csv_path, usecols=["URL", "label"])
    frame = frame.dropna(subset=["URL", "label"]).copy()
    frame["URL"] = frame["URL"].astype(str).str.strip()
    frame["label"] = frame["label"].astype(int)

    if label_one_is_legitimate:
        frame["label"] = frame["label"].map({1: 0, 0: 1})
    else:
        frame["label"] = frame["label"].map({1: 1, 0: 0})

    frame = frame.dropna(subset=["label"])
    frame["label"] = frame["label"].astype(int)
    return frame.rename(columns={"URL": "url"})[["url", "label"]]


def prepare_dataframe(
    frame: pd.DataFrame,
    max_per_class: int | None = 60_000,
    seed: int = 42,
) -> tuple[pd.DataFrame, PreparationReport]:
    """Validate, normalize, deduplicate, and optionally balance URL rows."""

    try:
        psl = snapshot_info()
    except Exception:
        psl = {}
    report = PreparationReport(
        source_rows=len(frame),
        max_per_class=max_per_class,
        seed=seed,
        psl_source=str(psl.get("source", "")),
        psl_version=str(psl.get("version", "")),
        psl_commit=str(psl.get("commit", "")),
        prepared_at=datetime.now(timezone.utc).isoformat(),
    )

    rows: list[dict[str, Any]] = []
    for url, label in zip(frame["url"].tolist(), frame["label"].tolist()):
        try:
            analysis = analyze_url(str(url), max_length=2048)
        except Exception:
            report.invalid_rows += 1
            continue
        rows.append(
            {
                "url": analysis.normalized.url,
                "label": int(label),
                "domain": analysis.normalized.registrable_domain,
            }
        )

    report.valid_rows = len(rows)
    if not rows:
        raise ValueError("No valid URLs remained after validation.")

    normalized = pd.DataFrame(rows)

    # Drop exact duplicate normalized URLs. If a URL appears with conflicting
    # labels, drop it entirely rather than leaking an ambiguous label.
    grouped = normalized.groupby("url")["label"].nunique()
    conflicts = set(grouped[grouped > 1].index)
    if conflicts:
        report.conflicting_label_rows = int(
            normalized["url"].isin(conflicts).sum()
        )
        normalized = normalized[~normalized["url"].isin(conflicts)]

    before_dedup = len(normalized)
    normalized = normalized.drop_duplicates(subset=["url"], keep="first")
    report.duplicate_rows = before_dedup - len(normalized)

    if max_per_class and max_per_class > 0:
        parts: list[pd.DataFrame] = []
        for label in (0, 1):
            subset = normalized[normalized["label"] == label]
            if len(subset) > max_per_class:
                subset = subset.sample(n=max_per_class, random_state=seed)
            parts.append(subset)
        normalized = pd.concat(parts, ignore_index=True)

    normalized = normalized.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    normalized["label"] = normalized["label"].astype(int)

    report.legitimate_rows = int((normalized["label"] == 0).sum())
    report.phishing_rows = int((normalized["label"] == 1).sum())
    report.output_rows = len(normalized)
    return normalized, report


def prepare_dataset(
    raw_csv: Path | None = None,
    output_csv: Path = DEFAULT_OUTPUT,
    metadata_path: Path = DEFAULT_METADATA,
    max_per_class: int | None = 60_000,
    seed: int = 42,
    download: bool = True,
    label_one_is_legitimate: bool = True,
) -> tuple[pd.DataFrame, PreparationReport]:
    """Full preparation pipeline used by the CLI and training script."""

    csv_path = raw_csv or ensure_raw_dataset(download=download)
    if not csv_path.exists():
        raise FileNotFoundError(
            f"Raw dataset not found at {csv_path}. "
            "Run python scripts/prepare_dataset.py first."
        )

    raw = load_raw_dataset(csv_path, label_one_is_legitimate=label_one_is_legitimate)
    prepared, report = prepare_dataframe(raw, max_per_class=max_per_class, seed=seed)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    prepared.to_csv(output_csv, index=False)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    with metadata_path.open("w", encoding="utf-8") as handle:
        json.dump(report.to_dict(), handle, indent=2)

    logger.info(
        "Prepared dataset: %s rows (%s legitimate, %s phishing)",
        report.output_rows,
        report.legitimate_rows,
        report.phishing_rows,
    )
    return prepared, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare the URL phishing dataset")
    parser.add_argument("--raw", type=Path, default=None, help="Path to the raw CSV")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument(
        "--max-per-class",
        type=int,
        default=60_000,
        help="Cap per class (0 = no cap)",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-download", action="store_true")
    args = parser.parse_args(argv)

    prepared, report = prepare_dataset(
        raw_csv=args.raw,
        output_csv=args.output,
        metadata_path=args.metadata,
        max_per_class=args.max_per_class or None,
        seed=args.seed,
        download=not args.no_download,
    )
    print(json.dumps(report.to_dict(), indent=2))
    print(f"\nSaved {len(prepared)} rows to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
