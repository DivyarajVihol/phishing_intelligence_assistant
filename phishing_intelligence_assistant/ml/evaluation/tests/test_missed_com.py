"""Tests for ml.evaluation.missed_com."""
import unittest

from apps.url_analyzer.parser import parse_url
from ml.evaluation.missed_com import analyze_missed_com, render_missed_com_md


class MissedComTests(unittest.TestCase):
    """Tests for missed .com splitting and first-half analysis."""

    def test_analyze_missed_com_splits_halves_and_defangs(self) -> None:
        urls = [
            parse_url("https://paypal-verify.com/login"),
            parse_url("https://my-blog.wixsite.com/test"),
            parse_url("https://random-shop-12.com/item"),
            parse_url("https://another-site.com/"),
        ]
        stats = analyze_missed_com(urls, seed=42)
        self.assertEqual(stats["total_missed_com"], 4)
        self.assertEqual(stats["first_half_count"], 2)
        self.assertEqual(stats["second_half_count"], 2)
        md = render_missed_com_md(stats)
        self.assertIn("First half analyzed", md)
        self.assertNotIn("https://", md)
