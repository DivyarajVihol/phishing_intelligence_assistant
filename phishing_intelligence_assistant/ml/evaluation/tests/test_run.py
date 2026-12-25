"""Fixture-based tests for ml.evaluation."""
import tempfile
import unittest
from pathlib import Path

from apps.core.types import ParsedURL, Prediction
from apps.url_analyzer.parser import parse_url
from ml.evaluation.datasets import load_benign_set, load_excluded_domains, load_phishing_set
from ml.evaluation.pipeline import evaluate_url
from ml.evaluation.run import run_baseline


def _fake_predict(parsed: ParsedURL) -> Prediction:
    """Deterministic offline predictor stub for tests."""
    is_bad = "phish" in parsed.registered_domain
    return Prediction(
        model_name="stub",
        model_version="0",
        label="phishing_like" if is_bad else "benign",
        score=0.9 if is_bad else 0.1,
        threshold=0.5,
    )


class EvaluationTests(unittest.TestCase):
    """Tests for dataset filtering, offline pipeline, and baseline report."""

    def test_load_phishing_set_filters_source_label_and_training(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ds = root / "dataset.csv"
            ds.write_text("registered_domain\ntrain-bad.com\n", encoding="utf-8")
            pt = root / "phishtrap.csv"
            pt.write_text(
                "url,label,source\n"
                "https://train-bad.com/a,1,phishing_database\n"
                "https://openphish-bad.com/a,1,openphish\n"
                "https://tranco-good.com/,0,tranco\n"
                "https://phish-one.com/a,1,phishing_database\n"
                "https://phish-one.com/b,1,phishing_database\n"
                "https://phish-two.nl/login,1,phishing_database\n",
                encoding="utf-8",
            )
            excluded = load_excluded_domains(ds)
            urls = load_phishing_set(pt, excluded, limit=10, seed=42)
            domains = {u.registered_domain for u in urls}
            self.assertEqual(domains, {"phish-one.com", "phish-two.nl"})

    def test_load_benign_set_rank_range_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ds = root / "dataset.csv"
            ds.write_text("registered_domain\nin-train.in\n", encoding="utf-8")
            maj = root / "majestic.csv"
            maj.write_text(
                "GlobalRank,Domain\n"
                "100,too-high.com\n"
                "50001,in-train.in\n"
                "50002,valid-one.com\n"
                "100000,valid-two.in\n"
                "100001,too-low.com\n",
                encoding="utf-8",
            )
            excluded = load_excluded_domains(ds)
            urls = load_benign_set(maj, excluded, limit=10, seed=42)
            self.assertEqual({u.original for u in urls}, {"https://valid-one.com/", "https://valid-two.in/"})

    def test_evaluate_url_not_run_does_not_cause_inconclusive(self) -> None:
        clean = evaluate_url(parse_url("https://example.org/"), predict_fn=_fake_predict)
        self.assertEqual(clean.verdict_key, "no_indicators")
        flagged = evaluate_url(parse_url("https://phish-site.com/login"), predict_fn=_fake_predict)
        self.assertIn(flagged.verdict_key, {"closer_look", "investigate"})

    def test_run_baseline_writes_defanged_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ds = root / "dataset.csv"
            ds.write_text("registered_domain\n", encoding="utf-8")
            pt = root / "phishtrap.csv"
            pt.write_text(
                "url,label,source\n"
                "https://missed-site.com/,1,phishing_database\n"
                "https://phish-bad.com/login,1,phishing_database\n",
                encoding="utf-8",
            )
            maj = root / "majestic.csv"
            maj.write_text("GlobalRank,Domain\n50001,clean-site.com\n50002,phish-fp.com\n", encoding="utf-8")
            hb = root / "hard.txt"
            hb.write_text("https://www.rbi.org.in/Scripts/NotificationUser.aspx\n", encoding="utf-8")
            out = root / "BASELINE.md"
            run_baseline(ds, pt, maj, hb, out, phishing_limit=10, benign_limit=10, seed=42, predict_fn=_fake_predict)
            text = out.read_text(encoding="utf-8")
            self.assertIn("Verdict Counts per Set", text)
            self.assertIn("hxxps://missed-site[.]com/", text)
            self.assertNotIn("https://missed-site.com/", text)
            self.assertIn("Offline only", text)
