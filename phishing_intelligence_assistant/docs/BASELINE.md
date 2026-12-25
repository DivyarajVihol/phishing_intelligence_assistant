# Detection Baseline Evaluation

- **Generated at (UTC)**: 2026-12-25 09:03:49 UTC
- **Random seed**: 42
- **Excluded training domains**: 179790
- **Command**: `python -m ml.evaluation.run`

## Verdict Counts per Set

| Set | Total | Investigate | Take a closer look | Quick look suggested | No indicators found | Inconclusive |
|---|---:|---:|---:|---:|---:|---:|
| Phishing (Phishing.Database) | 2000 | 0 | 344 | 623 | 1033 | 0 |
| Benign (Majestic 50k-100k) | 3000 | 0 | 55 | 286 | 2659 | 0 |
| Hard Benign (30 URLs) | 30 | 0 | 2 | 14 | 14 | 0 |

## Detection & False-Alarm Rates

| Set | Role | Quick look or higher | Closer look or higher |
|---|---|---:|---:|
| Phishing (Phishing.Database) | Detection rate (phishing) | 967/2000 (48.35%) | 344/2000 (17.20%) |
| Benign (Majestic 50k-100k) | False-alarm rate (benign) | 341/3000 (11.37%) | 55/3000 (1.83%) |
| Hard Benign (30 URLs) | False-alarm rate (benign) | 16/30 (53.33%) | 2/30 (6.67%) |

## TLD Breakdown (`.com`, `.nl`, `.in`)

| Set | TLD | Count | Quick look or higher | Closer look or higher |
|---|---|---:|---:|---:|
| Phishing (Phishing.Database) | `.com` | 817 | 211/817 (25.83%) | 37/817 (4.53%) |
| Phishing (Phishing.Database) | `.nl` | 2 | 0/2 (0.00%) | 0/2 (0.00%) |
| Phishing (Phishing.Database) | `.in` | 9 | 1/9 (11.11%) | 0/9 (0.00%) |
| Benign (Majestic 50k-100k) | `.com` | 1325 | 67/1325 (5.06%) | 4/1325 (0.30%) |
| Benign (Majestic 50k-100k) | `.nl` | 31 | 0/31 (0.00%) | 0/31 (0.00%) |
| Benign (Majestic 50k-100k) | `.in` | 12 | 3/12 (25.00%) | 0/12 (0.00%) |
| Hard Benign (30 URLs) | `.com` | 18 | 14/18 (77.78%) | 1/18 (5.56%) |
| Hard Benign (30 URLs) | `.nl` | 0 | 0/0 (0.00%) | 0/0 (0.00%) |
| Hard Benign (30 URLs) | `.in` | 1 | 1/1 (100.00%) | 1/1 (100.00%) |

## Checks Causing Flags

| Set | Check (`check_name`) | Flagged URLs |
|---|---|---:|
| Phishing (Phishing.Database) | `ml.prediction` | 831 |
| Phishing (Phishing.Database) | `lexical.suspicious_keywords` | 142 |
| Phishing (Phishing.Database) | `obfuscation.brand_mismatch` | 61 |
| Phishing (Phishing.Database) | `lexical.ip_host` | 51 |
| Phishing (Phishing.Database) | `lexical.subdomain_count` | 15 |
| Phishing (Phishing.Database) | `obfuscation.excessive_subdomains` | 15 |
| Phishing (Phishing.Database) | `brand.similarity` | 12 |
| Phishing (Phishing.Database) | `lexical.url_length` | 2 |
| Phishing (Phishing.Database) | `obfuscation.repeated_separators` | 2 |
| Benign (Majestic 50k-100k) | `ml.prediction` | 328 |
| Benign (Majestic 50k-100k) | `lexical.suspicious_keywords` | 10 |
| Benign (Majestic 50k-100k) | `brand.similarity` | 6 |
| Benign (Majestic 50k-100k) | `obfuscation.repeated_separators` | 1 |
| Benign (Majestic 50k-100k) | `obfuscation.non_ascii_punycode` | 1 |
| Hard Benign (30 URLs) | `lexical.suspicious_keywords` | 14 |
| Hard Benign (30 URLs) | `lexical.url_length` | 4 |
| Hard Benign (30 URLs) | `ml.prediction` | 3 |
| Hard Benign (30 URLs) | `brand.similarity` | 1 |

## 10 Missed Phishing (Defanged)

| # | Defanged URL | Verdict | Flagged Checks |
|---:|---|---|---|
| 1 | `hxxp://fustanemeqera[.]com` | No indicators found | *(none)* |
| 2 | `hxxp://eriks[.]com[.]sg` | No indicators found | *(none)* |
| 3 | `hxxp://aralireferencedyalpclibaghitbie[.]dkonto[.]pl` | No indicators found | *(none)* |
| 4 | `hxxp://fb[.]com-post-81173131[.]bebayuakademi[.]edu[.]my` | No indicators found | *(none)* |
| 5 | `hxxp://comptroller[.]texas-gm[.]cc` | No indicators found | *(none)* |
| 6 | `hxxp://ncnet[.]ro` | No indicators found | *(none)* |
| 7 | `hxxp://rockalanmarcel[.]com` | No indicators found | *(none)* |
| 8 | `hxxp://dinamicaenlineatusucursal[.]com` | No indicators found | *(none)* |
| 9 | `hxxp://pp-mademoisellebio[.]web[.]oxv[.]fr` | No indicators found | *(none)* |
| 10 | `hxxp://garena-ff-menbership[.]com` | No indicators found | *(none)* |

## 10 False Alarms - Majestic Benign (Defanged)

| # | Defanged URL | Verdict | Flagged Checks |
|---:|---|---|---|
| 1 | `hxxps://zhengpin[.]so/` | Quick look suggested | `ml.prediction` |
| 2 | `hxxps://almex[.]cn/` | Quick look suggested | `ml.prediction` |
| 3 | `hxxps://gztc[.]com[.]cn/` | Quick look suggested | `ml.prediction` |
| 4 | `hxxps://gay-xxx[.]one/` | Quick look suggested | `ml.prediction` |
| 5 | `hxxps://buyerseller[.]xyz/` | Take a closer look | `ml.prediction` |
| 6 | `hxxps://ca61firstss[.]shop/` | Quick look suggested | `ml.prediction` |
| 7 | `hxxps://amateur-xxx-tube[.]pro/` | Quick look suggested | `ml.prediction` |
| 8 | `hxxps://freewebsubmission[.]com/` | Quick look suggested | `ml.prediction` |
| 9 | `hxxps://ca61currents[.]top/` | Quick look suggested | `ml.prediction` |
| 10 | `hxxps://ca7beautifuls[.]shop/` | Quick look suggested | `ml.prediction` |

## False Alarms - Hard Benign (Defanged)

| # | Defanged URL | Verdict | Flagged Checks |
|---:|---|---|---|
| 1 | `hxxps://www[.]onlinesbi[.]sbi/personal/banking.html` | Quick look suggested | `lexical.suspicious_keywords`, `ml.prediction` |
| 2 | `hxxps://www[.]hdfcbank[.]com/personal/ways-to-bank/online-banking/netbanking` | Quick look suggested | `lexical.suspicious_keywords` |
| 3 | `hxxps://www[.]icicibank[.]com/personal-banking/insta-banking/internet-banking` | Quick look suggested | `lexical.suspicious_keywords` |
| 4 | `hxxps://www[.]axisbank[.]com/bank-smart/internet-banking/getting-started` | Quick look suggested | `lexical.suspicious_keywords` |
| 5 | `hxxps://www[.]kotak[.]com/en/personal-banking/accounts/savings-account.html` | Quick look suggested | `lexical.suspicious_keywords` |
| 6 | `hxxps://www[.]chase[.]com/personal/checking/secure-banking` | Quick look suggested | `lexical.suspicious_keywords` |
| 7 | `hxxps://www[.]bankofamerica[.]com/online-banking/sign-in/` | Quick look suggested | `lexical.suspicious_keywords` |
| 8 | `hxxps://www[.]thehindu[.]com/business/Economy/income-tax-return-filing-deadline-details/article68412345.ece` | Quick look suggested | `lexical.url_length` |
| 9 | `hxxps://indianexpress[.]com/article/business/banking-and-finance/rbi-digital-payment-security-rules-9123456/` | Quick look suggested | `lexical.url_length`, `lexical.suspicious_keywords` |
| 10 | `hxxps://timesofindia[.]indiatimes[.]com/business/india-business/how-to-verify-your-bank-account-online/articleshow/109876543.cms` | Quick look suggested | `lexical.url_length`, `lexical.suspicious_keywords` |

## Limitations

- **Offline only**: Threat intelligence feeds (PhishTank, URLhaus), DNS, RDAP, and redirect checks were `not_run`. Only local checks (lexical, obfuscation, brand similarity, and ML) contributed to verdicts.
- **Mostly bare domains**: The Majestic benign set consists entirely of bare homepage URLs (`https://domain/`), whereas real-world benign traffic and the hard benign set include paths and query strings.
- **Third-party labels**: Phishing labels come from a third-party list (`Phishing.Database` via Hugging Face `PhishTrap`) and may contain stale, parked, or mislabeled entries; Majestic Million ranks popularity rather than verified benignity.
