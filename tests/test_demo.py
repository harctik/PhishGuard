"""
The project page must run the same detector as the API, and its saved results must be current.
If one of these fails, run: python scripts/sync_demo.py
"""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))

from sync_demo import samples_js  # noqa: E402


def read(*parts):
    with open(os.path.join(PROJECT_ROOT, *parts), encoding="utf-8") as source:
        return source.read()


def test_page_runs_an_unchanged_copy_of_the_detector():
    assert read("docs", "py", "detector.py") == read("backend", "detector.py")


def test_saved_sample_results_are_current():
    assert read("docs", "samples.js") == samples_js()
