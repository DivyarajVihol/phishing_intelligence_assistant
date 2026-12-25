# Domain Age Study (RDAP)

- **Phishing sample**: 200 newest `Phishing.Database` domains (`67` known age, `133` unknown)
- **Benign sample**: 200 `Majestic` 50k-100k domains (`69` known age, `131` unknown)
- **Rate-limited early stop**: Yes

## Age Distribution by Set

| Set | Total | <30d | 30-89d | 90-179d | 180-364d | 365+d | Unknown |
|---|---:|---:|---:|---:|---:|---:|---:|
| Phishing (Phishing.Database) | 200 | 0 | 1 | 4 | 10 | 52 | 133 |
| Benign (Majestic 50k-100k) | 200 | 1 | 1 | 1 | 1 | 65 | 131 |

## Flagged Count by Age Cut-off (`age_days < cutoff`)

| Set | Known Age | <30 days | <90 days | <180 days | <365 days |
|---|---:|---:|---:|---:|---:|
| Phishing (Phishing.Database) | 67 | 0 (0.0%) | 1 (1.5%) | 5 (7.5%) | 15 (22.4%) |
| Benign (Majestic 50k-100k) | 69 | 1 (1.4%) | 2 (2.9%) | 3 (4.3%) | 4 (5.8%) |

## Notes & Bias

- **Rate-limited stop**: The lookup stopped at 289 of 400 domains because of rate limiting, so "Unknown" includes domains that were never looked up.
- **Small samples**: Only 67 phishing and 69 benign domains resolved to a known registration age.
- **Dead or removed domains**: Phishing domains that have already been taken down, expired, or removed from registry RDAP servers return `unknown`, which may bias the phishing age distribution toward surviving or longer-lived domains.
- **No changes made**: No domain-age cut-off or point weight change is made based on this measurement.
- **Scope**: RDAP queries `rdap.org` for the registered domain only; no submitted URLs were requested or opened.
