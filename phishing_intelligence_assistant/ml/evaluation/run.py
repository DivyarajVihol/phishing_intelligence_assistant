"""CLI entry point for offline detection baseline evaluation."""
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from apps.core.types import ParsedURL, Prediction
from apps.ml_engine.predict import predict
from ml.evaluation.datasets import (
    load_benign_set,
    load_excluded_domains,
    load_hard_benign_set,
    load_phishing_set,
)
from ml.evaluation.pipeline import evaluate_url, summarize_set
from ml.evaluation.report import render_baseline_md

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATASET_CSV = BASE_DIR / "ml" / "data" / "processed" / "dataset.csv"
DEFAULT_PHISHTRAP_CSV = BASE_DIR / "ml" / "data" / "raw" / "phishtrap_full.csv"
DEFAULT_MAJESTIC_CSV = BASE_DIR / "ml" / "data" / "raw" / "majestic_million.csv"
DEFAULT_HARD_BENIGN = Path(__file__).resolve().parent / "hard_benign.txt"
DEFAULT_OUTPUT_MD = BASE_DIR / "docs" / "BASELINE.md"


def run_baseline(
    dataset_csv: Path = DEFAULT_DATASET_CSV,
    phishtrap_csv: Path = DEFAULT_PHISHTRAP_CSV,
    majestic_csv: Path = DEFAULT_MAJESTIC_CSV,
    hard_benign_path: Path = DEFAULT_HARD_BENIGN,
    output_md: Path = DEFAULT_OUTPUT_MD,
    phishing_limit: int = 2000,
    benign_limit: int = 3000,
    seed: int = 42,
    predict_fn: Optional[Callable[[ParsedURL], Prediction]] = None,
) -> Path:
    """Run offline baseline evaluation and write docs/BASELINE.md."""
    fn = predict_fn or predict
    excluded = load_excluded_domains(dataset_csv)
    phish_urls = load_phishing_set(phishtrap_csv, excluded, limit=phishing_limit, seed=seed)
    benign_urls = load_benign_set(majestic_csv, excluded, limit=benign_limit, seed=seed)
    hard_urls = load_hard_benign_set(hard_benign_path)

    summaries = {
        "Phishing (Phishing.Database)": summarize_set(
            [evaluate_url(u, fn) for u in phish_urls], is_positive_set=True,
        ),
        "Benign (Majestic 50k-100k)": summarize_set(
            [evaluate_url(u, fn) for u in benign_urls], is_positive_set=False,
        ),
        "Hard Benign (30 URLs)": summarize_set(
            [evaluate_url(u, fn) for u in hard_urls], is_positive_set=False,
        ),
    }
    metadata = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "seed": seed,
        "excluded_domains": len(excluded),
    }
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_md.write_text(render_baseline_md(summaries, metadata), encoding="utf-8")
    return output_md


def main() -> None:
    """Run baseline evaluation with default project paths."""
    out = run_baseline()
    print(f"Wrote baseline report to {out}")


if __name__ == "__main__":
    main()
