"""Scikit-learn transformer wrapping LinkGuard URL features."""

from __future__ import annotations

import re
from typing import Any

import numpy as np
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin

from app.core.constants import FEATURE_NAMES
from app.core.features import extract_feature_vector

_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_WWW_PREFIX_RE = re.compile(r"^www\d*\.", re.IGNORECASE)
_URL_DELIMITER_RE = re.compile(r"[^a-zA-Z0-9]+")


def strip_scheme_for_tfidf(value: Any) -> str:
    """Remove scheme and ``www`` prefix so they cannot dominate TF-IDF.

    The PhiUSIIL dataset has a strong scheme/``www`` collection bias. Scheme
    presence is still extracted for heuristic explanations, and host structure
    remains available through the numeric features.
    """

    text = _SCHEME_PREFIX_RE.sub("", str(value))
    return _WWW_PREFIX_RE.sub("", text)


def tokenize_url_for_tfidf(value: Any) -> str:
    """Turn URL delimiters into spaces for word-level TF-IDF."""

    return _URL_DELIMITER_RE.sub(" ", strip_scheme_for_tfidf(value)).strip()


class URLNumericFeatures(BaseEstimator, TransformerMixin):
    """Convert an array of URL strings into the numeric feature matrix.

    ``exclude_features`` lets training omit features that are kept for
    explanations but should not drive the model (for example ``has_https``).
    """

    def __init__(self, exclude_features: tuple[str, ...] = ()) -> None:
        self.exclude_features = exclude_features

    def _indices(self) -> list[int]:
        excluded = set(self.exclude_features)
        return [index for index, name in enumerate(FEATURE_NAMES) if name not in excluded]

    def fit(self, X: Any, y: Any = None) -> "URLNumericFeatures":
        return self

    def transform(self, X: Any) -> sparse.csr_matrix:
        indices = self._indices()
        rows = []
        for url in X:
            vector = extract_feature_vector(str(url))
            rows.append([vector[index] for index in indices])
        return sparse.csr_matrix(np.asarray(rows, dtype=np.float64))

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        excluded = set(self.exclude_features)
        return np.asarray(
            [name for name in FEATURE_NAMES if name not in excluded], dtype=object
        )
