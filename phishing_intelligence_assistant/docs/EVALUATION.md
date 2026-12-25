# Look-Alike Check Evaluation (Batch 2 Additions)

- **Verified run**: 5030 URLs in 2.196 ms/URL (`docs/BASELINE.md` unchanged)

## Before vs After (Batch 1 -> Batch 2)

| Set | Before Quick+ | After Quick+ | Before Closer+ | After Closer+ |
|---|---:|---:|---:|---:|
| Phishing (`Phishing.Database`, n=2,000) | 967/2000 (48.35%) | 967/2000 (48.35%) | 344/2000 (17.20%) | 344/2000 (17.20%) |
| Benign (`Majestic 50k-100k`, n=3,000) | 341/3000 (11.37%) | 341/3000 (11.37%) | 55/3000 (1.83%) | 55/3000 (1.83%) |
| Hard Benign (n=30) | 16/30 (53.33%) | 16/30 (53.33%) | 2/30 (6.67%) | 2/30 (6.67%) |

## Newly Flagged Benign URLs (Defanged)

| # | Defanged URL | Verdict | Resembled Brand (Severity) |
|---:|---|---|---|
| - | *(none)* | - | - |

## Newly Flagged Phishing URLs (Defanged)

| # | Defanged URL | Verdict | Resembled Brand (Severity) |
|---:|---|---|---|
| - | *(none)* | - | - |

## Selection Decision

- **Selection rule**: Benign Quick+ rise under 0.5 percentage points and `parivaahan[.]nl` flagged.
- **Outcome**: Only **Variant A** (curated brands + `parivahan[.]gov[.]in`, homoglyph + doubled/dropped/edit-distance-1 + old dist-2 min length 8) passed. Variant A gave **no measured gain** on the test set (`48.35%` Quick+ / `17.20%` Closer+, identical to baseline).
- **Cleanup**: The files that produced the other variants (`data/reference_domains.csv`, `ml/evaluation/build_reference_domains.py`, `ml/evaluation/variants.py`) were removed.

## Historical Record: 50k Run Flags per Rule

| Rule | Phishing Flagged | Benign (Majestic) Flagged |
|---|---:|---:|
| Homoglyph substitution | 0 | 0 |
| Distance 1 (doubled/dropped letter) | 16 | 36 |
| Distance 1 (1-char substitution) | 21 | 68 |
| Distance 2 | 21 | 36 |
| Hyphen-separated part (>=7 chars) | 70 | 46 |
| Same label, different suffix | 15 | 145 |

## Historical Record: Variant Comparison (Baseline vs 50k vs A, B, C)

| Variant | Phishing Quick+ | Phishing Closer+ | Benign Quick+ | Benign Closer+ | Hard Quick+ | Hard Closer+ | `parivaahan[.]nl` |
|---|---:|---:|---:|---:|---:|---:|---|
| Baseline (before) | 967/2000 (48.35%) | 344/2000 (17.20%) | 341/3000 (11.37%) | 55/3000 (1.83%) | 16/30 (53.33%) | 2/30 (6.67%) | No |
| Current (50k, removed) | 1025/2000 (51.25%) | 373/2000 (18.65%) | 647/3000 (21.57%) | 63/3000 (2.10%) | 16/30 (53.33%) | 1/30 (3.33%) | Yes (medium) |
| Variant A (applied) | 967/2000 (48.35%) | 344/2000 (17.20%) | 341/3000 (11.37%) | 55/3000 (1.83%) | 16/30 (53.33%) | 2/30 (6.67%) | Yes (medium) |
| Variant B (A + top 10k narrow, removed) | 970/2000 (48.50%) | 346/2000 (17.30%) | 370/3000 (12.33%) | 56/3000 (1.87%) | 16/30 (53.33%) | 1/30 (3.33%) | Yes (medium) |
| Variant C (A + top 2k dist-1, removed) | 970/2000 (48.50%) | 344/2000 (17.20%) | 361/3000 (12.03%) | 56/3000 (1.87%) | 17/30 (56.67%) | 1/30 (3.33%) | Yes (medium) |
