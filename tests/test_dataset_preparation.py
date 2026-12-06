from __future__ import annotations

import pandas as pd

from app.ml.datasets.prepare import prepare_dataframe


def test_prepare_dataframe_uses_psl_for_domains() -> None:
    frame = pd.DataFrame(
        [
            {"url": "https://www.example.com/login", "label": 0},
            {"url": "https://abc.web.app/", "label": 0},
            {"url": "https://login.example.firebaseapp.com/", "label": 1},
            {"url": "https://x.duckdns.org/", "label": 1},
            {"url": "https://www.university.edu.au/", "label": 0},
        ]
    )

    prepared, report = prepare_dataframe(frame, max_per_class=None, seed=1)
    domains = dict(zip(prepared["url"], prepared["domain"]))

    assert domains["https://www.example.com/login"] == "example.com"
    assert domains["https://abc.web.app/"] == "abc.web.app"
    assert domains["https://login.example.firebaseapp.com/"] == (
        "example.firebaseapp.com"
    )
    assert domains["https://x.duckdns.org/"] == "x.duckdns.org"
    assert domains["https://www.university.edu.au/"] == "university.edu.au"
    assert report.psl_version
    assert report.psl_commit
