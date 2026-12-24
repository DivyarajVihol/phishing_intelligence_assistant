# REPORT_FACTS.md

## 1. PROJECT OVERVIEW
- **Purpose**: An open-source, explainable, defensible Django web application where an analyst submits a suspicious URL and receives an investigation combining parsed URL components, local lexical/obfuscation/brand-similarity heuristics, threat-intelligence lookups (PhishTank, URLhaus), an ML phishing-vs-benign prediction, and a deterministic 0–100 risk score and risk level, persisted to history with a dashboard and exportable reports. It is an **investigation assistant**, never a "safe/malicious" oracle.
- **Target Users**: Security analysts / investigators reviewing suspicious URLs (`docs/01_PROJECT_SPEC.md`, `docs/06_UI_GUIDELINES.md`).
- **In Scope (v1)**:
  - URL text and structure analysis only (destination is never opened by the MVP).
  - Binary ML classifier (phishing-like vs benign) on URL/domain features.
  - PhishTank (phishing) and URLhaus (malware) lookups, kept separate.
  - Investigation history with search/filter, metrics dashboard, structured HTML/PDF/JSON reports.
  - Later phases: brand look-alike similarity, DNS/RDAP domain-age enrichment, controlled HTTP redirect check.
- **Out of Scope / Non-Goals (`docs/01_PROJECT_SPEC.md`)**:
  - User accounts/login, multi-user permissions.
  - Browser extension, public API.
  - HTML, screenshot, JavaScript, or file inspection; downloading files.
  - Automatic blocking or takedown.
  - Character-Level CNN.
  - Celery, Redis, background workers, Docker, cloud deployment.
- **NEVER-OPEN Rule and Why (`docs/01_PROJECT_SPEC.md`, `docs/05_SECURITY_RULES.md`)**:
  - **Rule**: Nobody (user, browser, or server in the MVP) may follow a submitted URL by accident: no clickable `<a href>`, no "visit site" / "Open site" button (even for Low observed risk), no redirect to user-supplied URLs, no auto-open, no iframes, previews, or favicons. Every display uses `defang_url` (`hxxp`/`hxxps` and `[.]` in host) inside `<code>` plain text.
  - **Why**: Submitted URLs are untrusted and potentially hostile; accidental navigation or fetching could expose the analyst's browser/host to phishing, malware delivery, or tracking.
- **Wording Rules (`docs/01_PROJECT_SPEC.md`, `docs/06_UI_GUIDELINES.md`)**:
  - Risk levels: `"High risk"`, `"Medium risk"`, `"Low observed risk"`, `"Inconclusive"`. Never `"Safe"`, `"Clean"`, or `"Verified safe"`.
  - Score: called `"risk score"` (0–100, higher = more suspicious), never `"safety score"`.
  - Threat-intel no-match: `"No match found in this source at the time of lookup"`.
  - Threat-intel failure: `"Unavailable"` (never `"no match"` or `"safe"`).
  - Heuristic/ML findings: `"Suspicious indicators detected"` / warning, not proof; never `"Confirmed malicious"` unless a threat source confirms it.
  - ML output: `"model score"`, not `"probability"` (uncalibrated).
  - Limitation notice (verbatim): `"These results are indicators for investigation. They do not independently establish that a website is malicious or safe. A missing threat-feed record does not mean a URL is safe."`

---

## 2. TECH STACK
- **Python Version**:
  - `docs/02_TECH_STACK.md` / `AGENTS.md`: Python `3.12`
  - Actual environment (`.venv` & system): `Python 3.14.4`
- **Packages (`requirements.txt` vs `.venv`)**:

| Package | `requirements.txt` | Installed in `.venv` |
|---|---|---|
| `Django` | `>=5.2,<5.3` | `5.2.19` |
| `pandas` | `>=2.3,<3` | `2.3.3` |
| `numpy` | `>=1.26` | `2.5.5` |
| `scikit-learn` | `>=1.5` | `1.9.1` |
| `joblib` | `>=1.4` | `1.6.0` |
| `tldextract` | `>=5.1` | `5.4.0` |
| `requests` | `>=2.32` | `2.34.2` |
| `python-dotenv` | `>=1.0` | `1.2.4` |
| `dnspython` | `==2.9.2` | `2.9.2` |
| `reportlab` | `==5.1.1` | `5.1.1` |

- **Additional transitive packages in `.venv`**: `asgiref==3.13.0`, `certifi==2026.10.23`, `charset-normalizer==3.5.2`, `cloudpickle==3.1.2`, `filelock==4.2.11`, `idna==3.20`, `narwhals==2.28.0`, `pillow==13.0.0`, `pip==26.0.1`, `python-dateutil==4.0.0`, `pytz==2026.6`, `requests-file==3.0.1`, `scipy==1.18.1`, `sqlparse==0.6.1`, `threadpoolctl==3.8.0`, `tzdata==2026.6`, `urllib3==2.8.0`.
- **Key Django Settings (`config/settings.py`)**:
  - **Database**: `django.db.backends.sqlite3` at `BASE_DIR / "db.sqlite3"`.
  - **Cache**: `django.core.cache.backends.locmem.LocMemCache` (`LOCATION: "phishing-assistant-cache"`). (Note: `apps/threat_intel/service.py` uses a module-level dict `_CACHE` to stay plain Python.)
  - **Timezone**: `TIME_ZONE = "UTC"`, `USE_TZ = True`.
  - **Debug Default**: `DEBUG = os.environ.get("DJANGO_DEBUG", "True").lower() in ("true", "1", "yes")` (default `True`).
  - **Display Formats**: `DATE_DISPLAY_FORMAT = "d-M-Y"`, `DATETIME_DISPLAY_FORMAT = "d-M-Y h:i A"`.
  - **Test Isolation Guard**: If `"test" in sys.argv`, `ENABLE_DNS_RDAP` and `ENABLE_REDIRECT_CHECK` are forced `False`.
- **Frontend Approach (`docs/02_TECH_STACK.md`, `docs/06_UI_GUIDELINES.md`)**:
  - Server-rendered Django templates (`templates/base.html` + per-app templates).
  - Single vanilla CSS file (`static/css/style.css`) with `:root` design tokens; charts on Dashboard use plain HTML tables, `<progress>` bars, and CSS bars.
  - Single small vanilla JS file (`static/js/app.js`).
  - No React, Vue, Bootstrap, Tailwind, jQuery, CDN scripts/fonts, or chart libraries.
- **Rationale for Major Choices (`docs/02_TECH_STACK.md`, `docs/04_ML_DATA_SPEC.md`)**:
  - `tldextract` with `suffix_list_urls=()`: uses bundled public suffix list so it never makes network calls at request time.
  - Plain-Python core modules (`core`, `url_analyzer`, `ml_engine`, `risk_engine`, `threat_intel`): no Django imports so ML training scripts can reuse them directly.
  - `pandas` pinned `<3` (`2.3.3`): pandas 3.x is blocked by Windows application-control policy on the development machine.
  - `csv` stdlib in `prepare_data.py`: avoids pandas 3.x policy issues during data prep.
  - Single-user local SQLite + `LocMemCache`: avoids PostgreSQL/Redis/Docker/Celery complexity for v1.

---

## 3. ARCHITECTURE
- **Layer Diagram (`docs/03_ARCHITECTURE.md`)**:
```text
views (apps/analysis, apps/dashboard, apps/reports)
  -> services (apps/analysis/services.py)
       -> modules (apps/url_analyzer | apps/threat_intel | apps/ml_engine | apps/risk_engine)
            -> core (apps/core/types.py)
```
- **Plain-Python Isolation Rule**:
  - `core`, `url_analyzer`, `ml_engine`, `risk_engine`, and `threat_intel` are plain Python packages and must **not** import Django.
  - Only `analysis`, `dashboard`, and `reports` are Django apps with views; only `analysis` has models.
  - Modules never import from `analysis`, views, or each other sideways (they share `apps.core.types`).

- **Modules under `apps/` and `ml/`**:

| File | One-line Purpose | Lines | Public Functions / Classes |
|---|---|---|---|
| `apps/core/types.py` | Shared frozen dataclasses (`ParsedURL`, `Finding`, `ThreatLookup`, `Prediction`, `Assessment`) | 69 | `ParsedURL`, `Finding`, `ThreatLookup`, `Prediction`, `Assessment` |
| `apps/analysis/models.py` | Django ORM models for persisted investigations and records | 78 | `Investigation`, `ParsedURLRecord`, `FindingRecord`, `ThreatIntelLookupRecord`, `MLPredictionRecord` |
| `apps/analysis/migrations/0001_initial.py` | Initial database migration creating all 5 models | 90 | `Migration` |
| `apps/analysis/services.py` | End-to-end URL analysis orchestrator | 56 | `analyse_url` |
| `apps/analysis/runners.py` | Exception-isolating wrappers for each check module | 145 | `run_lexical`, `run_obfuscation`, `run_brand`, `run_dns_rdap`, `run_redirects`, `run_ml`, `run_threat_intel` |
| `apps/analysis/persistence.py` | Atomic DB persistence and result-page context builder | 129 | `save_investigation`, `get_investigation_context` |
| `apps/analysis/views.py` | Thin HTTP views for submit, result, and history | 96 | `submit`, `result`, `history` |
| `apps/analysis/forms.py` | Django forms for URL submission and history filtering | 98 | `URLSubmissionForm`, `HistoryFilterForm` |
| `apps/analysis/history.py` | Queryset filtering helpers for History page | 117 | `filter_by_search`, `filter_by_date_range`, `filter_by_risk_level`, `filter_by_intel`, `filter_by_phishtank`, `filter_by_urlhaus`, `filter_by_status`, `filter_by_ml_result`, `apply_history_filters`, `get_history_queryset` |
| `apps/analysis/urls.py` | URL routing for submit, result, and history | 11 | — |
| `apps/analysis/apps.py` | Django app config for `analysis` | 8 | `AnalysisConfig` |
| `apps/analysis/templatetags/defang.py` | `defang` template filter wrapping `defang_url` | 14 | `defang` |
| `apps/analysis/templatetags/dates.py` | `fmt_date` and `fmt_datetime` English display filters | 54 | `fmt_date`, `fmt_datetime` |
| `apps/url_analyzer/constants.py` | Thresholds, suspicious tokens, 32 brand domains, redirect limits | 102 | — |
| `apps/url_analyzer/parser.py` | URL validation, parsing, normalization, and IP detection | 117 | `parse_url`, `InvalidURLError` |
| `apps/url_analyzer/defang.py` | Defang URLs (`http`->`hxxp`, host `.`->`[.]`) | 53 | `defang_url` |
| `apps/url_analyzer/features.py` | Numeric URL and registered-domain feature extraction | 149 | `extract_features`, `domain_features` |
| `apps/url_analyzer/lexical.py` | Lexical heuristic checks (`url_length`, `subdomain_count`, `ip_host`, `suspicious_keywords`, `at_symbol`, `https_scheme`) | 143 | `check_lexical` |
| `apps/url_analyzer/obfuscation.py` | Obfuscation checks (percent-encoding, userinfo, separators, IDN/punycode, subdomains, brand mismatch) | 156 | `check_obfuscation` |
| `apps/url_analyzer/brand.py` | Edit-distance brand similarity check on registered domain | 83 | `check_brand_similarity` |
| `apps/url_analyzer/domain_checks.py` | Optional DNS (A/AAAA/MX/NS) and RDAP (`rdap.org`) checks | 135 | `check_dns`, `check_rdap` |
| `apps/url_analyzer/redirects.py` | Controlled HTTP redirect chain checker (up to 5 hops) | 177 | `check_redirects` |
| `apps/url_analyzer/redirect_guard.py` | SSRF and DNS-rebinding IP/scheme/port validator | 106 | `validate_target`, `BlockedTargetError`, `ValidatedTarget` |
| `apps/url_analyzer/redirect_fetch.py` | Pinned-IP HEAD/streaming-GET HTTP header fetcher | 85 | `fetch_hop_headers` |
| `apps/threat_intel/phishtank.py` | PhishTank API connector | 77 | `lookup` |
| `apps/threat_intel/urlhaus.py` | URLhaus API connector | 61 | `lookup` |
| `apps/threat_intel/service.py` | Caching wrapper and `ThreatLookup` -> `Finding` mapper | 91 | `clear_cache`, `query_sources`, `to_findings` |
| `apps/ml_engine/predict.py` | Model artifact loader, `build_row`, and `predict` | 75 | `build_row`, `load_model`, `predict`, `ModelUnavailable` |
| `apps/risk_engine/rules.py` | Scoring weights, group caps, bands, and wording constants | 61 | — |
| `apps/risk_engine/engine.py` | Pure-function risk score and level assessment engine | 165 | `assess` |
| `apps/dashboard/metrics.py` | ORM aggregations for all dashboard metrics | 182 | `get_total_analyses`, `get_risk_distribution`, `get_threat_intel_metrics`, `get_activity_over_time`, `get_top_domains`, `get_top_tlds`, `get_check_availability`, `get_ml_distribution`, `get_dashboard_metrics` |
| `apps/dashboard/views.py` | Dashboard view rendering `dashboard/dashboard.html` | 11 | `dashboard` |
| `apps/dashboard/urls.py` | URL routing for `/dashboard/` | 8 | — |
| `apps/dashboard/apps.py` | Django app config for `dashboard` | 9 | `DashboardConfig` |
| `apps/reports/builder.py` | Canonical report dictionary builder for HTML/JSON/PDF | 173 | `build_report` |
| `apps/reports/pdf.py` | ReportLab PDF generator with numbered footer | 61 | `generate_pdf_bytes` |
| `apps/reports/pdf_sections.py` | ReportLab flowables and plain-text extraction for PDF | 196 | `clean_pdf_text`, `esc`, `make_pdf_styles`, `extract_report_text_lines`, `build_header_and_assessment`, `build_intel_and_ml_sections`, `build_findings_and_footer_sections` |
| `apps/reports/views.py` | Report views for HTML, JSON, and PDF downloads | 36 | `report_html`, `report_json`, `report_pdf` |
| `apps/reports/urls.py` | URL routing for `/report/<id>/`, `/json/`, `/pdf/` | 10 | — |
| `apps/reports/apps.py` | Django app config for `reports` | 9 | `ReportsConfig` |
| `ml/training/prepare_data.py` | Dataset cleaning, leakage audit, dedup, and deterministic splitting | 197 | `convert_label`, `assign_split`, `load_raw_rows`, `load_phishtank_rows`, `parse_rows`, `exclude_shared_hosting`, `compute_leakage_stats`, `print_leakage_report`, `remove_duplicate_urls`, `deduplicate_domain_labels`, `remove_conflicted_domains`, `assign_splits_with_recent`, `write_dataset`, `print_counts`, `print_split_sizes`, `prepare_dataset`, `main` |
| `ml/training/train.py` | Model training, validation PR-AUC comparison, and artifact saving | 198 | `extract_domain_features_matrix`, `load_dataset`, `build_models`, `fit_and_compare`, `save_artifacts`, `train_pipeline`, `main` |
| `ml/training/evaluate.py` | Threshold tuning, metrics, sanity checks, and evaluation markdown | 197 | `find_best_threshold`, `find_precision_threshold`, `compute_metrics`, `ml_points`, `compute_sanity_rows`, `get_top_ngrams`, `compute_tld_breakdown`, `get_top_errors`, `compute_source_recall`, `format_ngram_table`, `format_error_table`, `format_tld_table`, `format_comparison_table`, `format_options_table_md`, `format_sanity_table_md`, `format_dataset_and_drops_md`, `build_evaluation_markdown` |

- **Exact Ordered Steps of `analyse_url(raw: str)` (`services.py`, `runners.py`, `persistence.py`)**:
  1. Read `MAX_URL_LENGTH` from `settings` (default `2048`) and call `parse_url(raw, max_len=max_len)`. (Raises `InvalidURLError` on invalid URL; nothing is saved.)
  2. `run_lexical(parsed, check_fn=check_lexical)` — catches exceptions as `lexical.error` (`unavailable`).
  3. `run_obfuscation(parsed, check_fn=check_obfuscation)` — catches exceptions as `obfuscation.error` (`unavailable`).
  4. `run_brand(parsed, check_fn=check_brand_similarity)` — catches exceptions as `brand.error` (`unavailable`).
  5. `run_ml(parsed, predict_fn=predict)` — if `parsed.is_ip_host`, returns `None` and `ml.prediction` with `status="not_run"`; otherwise calls `predict(parsed)` and builds `ml.prediction` (`flagged`/`clear`), catching exceptions as `unavailable`.
  6. `run_threat_intel(parsed, intel_service=threat_intel_service)` — calls `query_sources(parsed, settings)` and `to_findings(lookups)`; catches exceptions as `intel.service` (`unavailable`).
  7. `run_dns_rdap(parsed, dns_fn=check_dns, rdap_fn=check_rdap)` — returns `[]` unless `settings.ENABLE_DNS_RDAP` is `True`; otherwise runs `check_dns` and `check_rdap` with `EXTERNAL_TIMEOUT_SECONDS` (default `5`), catching exceptions as `unavailable`.
  8. `run_redirects(parsed, redirect_fn=check_redirects)` — returns `[]` unless `settings.ENABLE_REDIRECT_CHECK` is `True`; otherwise runs `check_redirects` with `EXTERNAL_TIMEOUT_SECONDS` (default `5`), catching exceptions as `redirect.chain` (`unavailable`).
  9. Combine all findings in order (`lexical + obfuscation + brand + ml + intel + enrichment`) and call `assess(all_findings)`.
  10. Call `save_investigation(...)` inside `transaction.atomic()`:
      - Create `Investigation` (`submitted_url=raw`, `status="completed"`, `overall_level=assessment.level`, `score=assessment.score`, `summary=assessment.summary`, `model_version=ml_pred.model_version if ml_pred else ""`).
      - Create `ParsedURLRecord`.
      - Bulk-create `FindingRecord` rows.
      - Bulk-create `ThreatIntelLookupRecord` rows.
      - Create `MLPredictionRecord` if `ml_pred is not None`.
      - Return the saved `Investigation`.

---

## 4. DATA MODEL
All models live in `apps/analysis/models.py`.

| Model | Field | Type & Options | Relationship |
|---|---|---|---|
| `Investigation` | `id` | `BigAutoField(primary_key=True)` | — |
| | `submitted_url` | `TextField()` | — |
| | `submitted_at` | `DateTimeField(auto_now_add=True)` | — |
| | `status` | `CharField(max_length=32, default="completed")` | — |
| | `overall_level` | `CharField(max_length=32)` | — |
| | `score` | `IntegerField(null=True, blank=True)` | — |
| | `summary` | `TextField(blank=True)` | — |
| | `model_version` | `CharField(max_length=64, blank=True)` | — |
| `ParsedURLRecord` | `investigation` | `ForeignKey(Investigation, on_delete=CASCADE, related_name="parsed_urls")` | Many-to-one -> `Investigation` |
| | `original` | `TextField()` | — |
| | `normalized` | `TextField()` | — |
| | `scheme` | `CharField(max_length=32)` | — |
| | `scheme_assumed` | `BooleanField(default=False)` | — |
| | `hostname` | `CharField(max_length=255)` | — |
| | `subdomain` | `CharField(max_length=255, blank=True)` | — |
| | `registered_domain` | `CharField(max_length=255, blank=True)` | — |
| | `suffix` | `CharField(max_length=64, blank=True)` | — |
| | `port` | `IntegerField(null=True, blank=True)` | — |
| | `userinfo` | `CharField(max_length=255, blank=True)` | — |
| | `path` | `TextField(blank=True)` | — |
| | `query` | `TextField(blank=True)` | — |
| | `fragment` | `TextField(blank=True)` | — |
| | `is_ip_host` | `BooleanField(default=False)` | — |
| `FindingRecord` | `investigation` | `ForeignKey(Investigation, on_delete=CASCADE, related_name="findings")` | Many-to-one -> `Investigation` |
| | `check_name` | `CharField(max_length=128)` | — |
| | `category` | `CharField(max_length=64)` | — |
| | `status` | `CharField(max_length=32)` | — |
| | `severity` | `CharField(max_length=32)` | — |
| | `explanation` | `TextField()` | — |
| | `evidence` | `JSONField(default=dict, blank=True)` | — |
| | `source` | `CharField(max_length=64, blank=True)` | — |
| | `checked_at` | `DateTimeField(null=True, blank=True)` | — |
| `ThreatIntelLookupRecord` | `investigation` | `ForeignKey(Investigation, on_delete=CASCADE, related_name="threat_lookups")` | Many-to-one -> `Investigation` |
| | `source` | `CharField(max_length=64)` | — |
| | `queried_at` | `DateTimeField(null=True, blank=True)` | — |
| | `query_status` | `CharField(max_length=32)` | — |
| | `matched` | `BooleanField(default=False)` | — |
| | `source_record_id` | `CharField(max_length=128, null=True, blank=True)` | — |
| | `response_summary` | `JSONField(default=dict, blank=True)` | — |
| | `error` | `TextField(null=True, blank=True)` | — |
| `MLPredictionRecord` | `investigation` | `ForeignKey(Investigation, on_delete=CASCADE, related_name="ml_predictions")` | Many-to-one -> `Investigation` |
| | `model_name` | `CharField(max_length=64)` | — |
| | `model_version` | `CharField(max_length=64)` | — |
| | `predicted_class` | `CharField(max_length=32)` | — |
| | `score` | `FloatField()` | — |
| | `threshold` | `FloatField()` | — |

- **Migrations**:
  - `apps/analysis/migrations/0001_initial.py` (created 2026-11-19): creates `Investigation`, `FindingRecord`, `MLPredictionRecord`, `ParsedURLRecord`, `ThreatIntelLookupRecord`.

---

## 5. ROUTES AND PAGES

| URL Pattern | Name | View | HTTP Methods | Template | What the Page / Response Shows |
|---|---|---|---|---|---|
| `/` | `submit` | `apps.analysis.views.submit` | `GET`, `POST` | `analysis/submit.html` | URL input form, Analyse button, View History link, third-party lookup notice, optional redirect-check notice; POST redirects to `result` on success |
| `/result/<int:id>/` | `result` | `apps.analysis.views.result` | `GET` | `analysis/result.html` | Defanged URL + Copy/PDF/JSON buttons, Overall Assessment (badge, score, coverage, summary, reasons, points breakdown), Threat Intelligence table, Local Findings, ML Prediction, Domain Enrichment (if present), Unavailable Checks, Parsed URL Components, Limitation notice |
| `/analysis/<int:id>/` | `analysis_result` | `apps.analysis.views.result` | `GET` | `analysis/result.html` | Alias for `result` |
| `/history/` | `history` | `apps.analysis.views.history` | `GET` | `analysis/history.html` | Search/filter form, 25-per-page paginated table of defanged URLs, risk badges, scores, intel matches, ML result, View details & Download PDF links |
| `/dashboard/` | `dashboard` | `apps.dashboard.views.dashboard` | `GET` | `dashboard/dashboard.html` | Stat cards, Risk Level Distribution, Threat Intelligence Matches, ML Prediction Distribution, Top 10 Registered Domains & TLDs, Check Availability by Group, Activity Over Time (30 days) |
| `/report/<int:id>/` | `report` | `apps.reports.views.report_html` | `GET` | `reports/report.html` | Print-friendly structured HTML investigation report with Back/Download JSON/Print buttons |
| `/report/<int:id>/json/` | `report_json` | `apps.reports.views.report_json` | `GET` | — | JSON attachment download: `Content-Disposition: attachment; filename="report_<id>.json"` |
| `/report/<int:id>/pdf/` | `report_pdf` | `apps.reports.views.report_pdf` | `GET` | — | PDF attachment download: `Content-Disposition: attachment; filename="investigation-report-<id>.pdf"` |

---

## 6. DETECTION CHECKS CATALOGUE

| `check_name` | Group | What It Detects | Thresholds / Constants (`constants.py`) | Statuses & Severities | Explanation Wording |
|---|---|---|---|---|---|
| `lexical.url_length` | `lexical` | Raw URL length exceeds threshold | `LEXICAL_MAX_URL_LENGTH = 100` | `flagged` / `low` | `"URL length ({length} characters) exceeds the threshold of 100. Long URLs may be used to obscure destinations, but this is a warning, not proof."` |
| `lexical.subdomain_count` | `lexical` | Subdomain label count exceeds threshold | `LEXICAL_MAX_SUBDOMAINS = 3` | `flagged` / `medium` | `"Hostname contains {count} subdomain levels (threshold 3). Excessive subdomains can mimic legitimate domains, but this is a warning, not proof."` |
| `lexical.ip_host` | `lexical` | Numerical IPv4/IPv6 address used as host | `parsed.is_ip_host` | `flagged` / `medium` | `"URL uses a numerical IP address instead of a domain name. Direct IP hosting is common in unmanaged or hostile infrastructure, but this is a warning, not proof."` |
| `lexical.suspicious_keywords` | `lexical` | Presence of 21 sensitive auth/security tokens in lowercase raw URL | `SUSPICIOUS_TOKENS` (21 tokens: `account`, `auth`, `banking`, `confirm`, `credential`, `ebayisapi`, `invoice`, `login`, `password`, `payment`, `recover`, `secure`, `security`, `signin`, `submit`, `support`, `update`, `verification`, `verify`, `wallet`, `webscr`) | `flagged` / `low` (1 match) or `medium` (>1 matches) | `"URL contains sensitive security keywords: {matched}. Keywords targeting authentication often appear in phishing lures, but this is a warning, not proof."` |
| `lexical.at_symbol` | `lexical` | `@` character in raw URL or `parsed.userinfo` | `"@" in parsed.original or parsed.userinfo` | `flagged` / `medium` | `"URL contains an '@' character in the authority section. Preceding text is ignored by browsers for destination host lookup, but this is a warning, not proof."` |
| `lexical.https_scheme` | `lexical` | Explicit non-HTTPS scheme (`scheme != "https"` and not `scheme_assumed`) | `ALLOWED_SCHEMES = ("http", "https")` | `flagged` / `info` | `"URL does not use HTTPS encryption. Unencrypted HTTP communication is insecure, though non-HTTPS is a warning, not proof of malice."` |
| `lexical.error` | `lexical` | Runner exception fallback | — | `unavailable` / `info` | `"Lexical heuristic checks were unavailable."` |
| `obfuscation.percent_encoding` | `obfuscation` | `%` in hostname or path | `"%" in parsed.hostname` or `parsed.path` | `flagged` / `medium` (host) or `low` (path) | `"Percent-encoding ('%') was detected in the URL {comp}. Encoding characters can bypass simple keyword filters or conceal text, but this is a warning, not proof."` |
| `obfuscation.userinfo_deception` | `obfuscation` | `@` userinfo credentials preceding host | `bool(parsed.userinfo)` | `flagged` / `high` | `"URL contains '@' userinfo credentials ('{userinfo}') before destination host '{hostname}'. Preceding text is ignored for host resolution and can mislead users, but this is a warning, not proof."` |
| `obfuscation.repeated_separators` | `obfuscation` | `//` in path or `--` in hostname (excluding `xn--`) | `"//" in path` or `"--" in hostname.replace("xn--", "")` | `flagged` / `low` | `"Repeated separators ('//' in path or '--' in host) were detected. Consecutive delimiters are sometimes used to disguise folder structures or domains, but this is a warning, not proof."` |
| `obfuscation.non_ascii_punycode` | `obfuscation` | Non-ASCII chars (`ord > 127`) or `xn--` in hostname | `ord(c) > 127` or `"xn--" in hostname` | `flagged` / `medium` | `"Hostname uses non-ASCII characters or punycode encoding ('xn--'). Internationalized domain names can facilitate lookalike homograph attacks, though IDNs can be legitimate. This is a warning, not proof."` |
| `obfuscation.excessive_subdomains` | `obfuscation` | Subdomain count exceeds threshold | `LEXICAL_MAX_SUBDOMAINS = 3` | `flagged` / `low` | `"Hostname contains {count} subdomain levels (threshold 3). Deep subdomain nesting can mimic reputable domain structures, but this is a warning, not proof."` |
| `obfuscation.brand_mismatch` | `obfuscation` | Brand token in subdomain/path when registered domain lacks it | `BRAND_TOKENS` (derived from `BRAND_DOMAINS`) | `flagged` / `high` | `"Recognized brand token ({mismatches}) appears in subdomain/path while registered domain is '{reg}'. Brand names placed in subcomponents often impersonate legitimate services, but this is a warning, not proof."` |
| `obfuscation.error` | `obfuscation` | Runner exception fallback | — | `unavailable` / `info` | `"Obfuscation checks were unavailable."` |
| `brand.similarity` | `brand` | Registered domain impersonating one of 32 known brands | `BRAND_MIN_LABEL_LEN = 5`, `BRAND_DIST1_MEDIUM_MIN_LEN = 7`, `BRAND_DIST2_LOW_MIN_LEN = 8`, `BRAND_MAX_EDIT_DISTANCE = 2` | `flagged` / `high`, `medium`, or `low` | `"Registered domain '{reg}' resembles '{brand_domain}' ({reason}). This is a warning, not proof."` |
| `brand.error` | `brand` | Runner exception fallback | — | `unavailable` / `info` | `"Brand similarity checks were unavailable."` |
| `intel.phishtank` / `intel.urlhaus` | `intel` | Threat-feed URL lookup | `EXTERNAL_TIMEOUT_SECONDS = 5`, `LOOKUP_CACHE_TTL_SECONDS = 3600` | `flagged`/`high`, `clear`/`info`, `unavailable`/`info`, `not_run`/`info` | Match: `"URL matched entry in {source} threat intelligence lookup."`; No match: `"No match found in this source at the time of lookup."`; Unavailable: `"{source} threat intelligence lookup was unavailable."`; Not run: `"{source} source is not configured or disabled."` |
| `intel.service` | `intel` | Runner exception fallback | — | `unavailable` / `info` | `"Threat intelligence lookups were unavailable."` |
| `ml.prediction` | `ml` | Registered-domain ML classifier score vs threshold | `threshold = 0.7771166...` (v2), skipped if `is_ip_host` | `flagged`/`medium`, `clear`/`info`, `not_run`/`info`, `unavailable`/`info` | Flagged: `"ML model scored URL as phishing-like (score {s:.4f} >= {t:.4f})."`; Clear: `"ML model scored URL as benign (score {s:.4f} < {t:.4f})."`; IP host: `"ML is not applicable to IP-address hosts (the model was trained on domain names)."`; Error: `"ML model prediction was unavailable."` |
| `dns.records` | `dns` | DNS A, AAAA, MX, NS resolution on registered domain (gated by `ENABLE_DNS_RDAP`) | `EXTERNAL_TIMEOUT_SECONDS = 5`, `_MAX_DOMAIN_LEN = 253` | `clear`/`info`, `flagged`/`low` (no A/AAAA), `unavailable`/`info` | Clear: `"DNS records resolved."` or `"DNS A/AAAA records resolved (no MX record; informational only)."`; Flagged: `"Domain '{domain}' has no A or AAAA DNS records. This is a warning, not proof."`; Error: `"DNS lookup was unavailable."` |
| `rdap.domain_age` | `rdap` | Domain registration age via `rdap.org` (gated by `ENABLE_DNS_RDAP`) | `<7` days `high`, `<30` `medium`, `<90` `low`, `>=90` `clear`/`info`; `_MAX_RDAP_REDIRECTS = 3`, `_MAX_RDAP_BYTES = 1048576` | `clear`/`info`, `flagged`/`high|medium|low`, `unavailable`/`info` | Clear: `"Domain age is {age_days} days."`; Flagged: `"Domain was registered {age_days} days ago. Newly registered domains can be risky, though this is a warning, not proof."`; Missing/Error: `"RDAP registration date was missing or hidden."` / `"RDAP domain age lookup was unavailable."` |
| `redirect.chain` | `redirect` | HTTP redirect chain up to 5 hops (gated by `ENABLE_REDIRECT_CHECK`) | `REDIRECT_MAX_HOPS = 5`, `REDIRECT_TOTAL_BUDGET_SECONDS = 10`, `REDIRECT_LONG_CHAIN_THRESHOLD = 3`, `REDIRECT_ALLOWED_PORTS = (80, 443)` | `clear`/`info`, `flagged`/`low` (cross-domain) or `medium` (>3 hops), `unavailable`/`info` | 0 hops: `"No redirects observed (single-host response)."`; Same-domain: `"Same-domain redirect observed ({n} hop(s))."`; Cross-domain: `"Redirected to a different registered domain ({n} hop(s))."`; Long chain: `"Long redirect chain observed ({n} hops)."` |
| `redirect.blocked` | `redirect` | Blocked scheme, port, localhost, or non-global IP | `REDIRECT_ALLOWED_SCHEMES = ("http", "https")`, `REDIRECT_ALLOWED_PORTS = (80, 443)` | `not_run`/`info` (initial URL) or `flagged`/`medium` (later hop) | Initial: `"Redirect check skipped: the submitted address is not a public host ({reason})."`; Hop: `"Redirect check blocked target ({reason})."` |

- **Brand Look-Alike Details (`apps/url_analyzer/constants.py`, `apps/url_analyzer/brand.py`)**:
  - **32 `BRAND_DOMAINS`**:
    - Indian banks, payment systems, and public services (12): `sbi.co.in`, `hdfcbank.com`, `icicibank.com`, `axisbank.com`, `kotak.com`, `pnbindia.in`, `bankofbaroda.in`, `paytm.com`, `phonepe.com`, `npci.org.in`, `irctc.co.in`, `flipkart.com`.
    - Global services, financial, and logistics brands (20): `paypal.com`, `google.com`, `microsoft.com`, `apple.com`, `amazon.com`, `netflix.com`, `facebook.com`, `instagram.com`, `whatsapp.com`, `linkedin.com`, `dropbox.com`, `adobe.com`, `chase.com`, `dhl.com`, `fedex.com`, `github.com`, `yahoo.com`, `outlook.com`, `icloud.com`, `americanexpress.com`.
  - **Rules**:
    - Skips IP hosts, empty registered domains, and exact matches in `BRAND_DOMAINS`.
    - Extracts primary label (without public suffix) and normalizes look-alikes (`0`->`o`, `1`->`l`, `rn`->`m`, `vv`->`w`).
    - Minimum label length for both target and brand label: `BRAND_MIN_LABEL_LEN = 5` (e.g., `sbi`, `dhl` are skipped).
    - Same label on different suffix -> `medium` (distance 0).
    - Normalized look-alike equals brand label -> `high` (distance 0).
    - Levenshtein edit distance `1` -> `medium` if `len(label) >= 7` (`BRAND_DIST1_MEDIUM_MIN_LEN`), else `low`.
    - Levenshtein edit distance `2` (`BRAND_MAX_EDIT_DISTANCE`) -> `low` if `len(label) >= 8` (`BRAND_DIST2_LOW_MIN_LEN`).

---

## 7. THREAT INTELLIGENCE

| Property | PhishTank (`apps/threat_intel/phishtank.py`) | URLhaus (`apps/threat_intel/urlhaus.py`) |
|---|---|---|
| **Endpoint** | `https://checkurl.phishtank.com/checkurl/` | `https://urlhaus-api.abuse.ch/v1/url/` |
| **Method & Form Fields** | `POST`, `data={"url": parsed.normalized, "format": "json"}` (+ `"app_key"` if `PHISHTANK_APP_KEY` non-empty) | `POST`, `data={"url": parsed.normalized}` |
| **Headers** | `{"User-Agent": settings.PHISHTANK_USER_AGENT}` | `{"Auth-Key": settings.URLHAUS_AUTH_KEY}` |
| **Redirects** | `allow_redirects=False` | `allow_redirects=False` |
| **Timeout** | `EXTERNAL_TIMEOUT_SECONDS` (default `5`) | `EXTERNAL_TIMEOUT_SECONDS` (default `5`) |
| **Not Configured Rule** | `ENABLE_PHISHTANK` is `False` -> `status="not_configured"` | `ENABLE_URLHAUS` is `False` OR `URLHAUS_AUTH_KEY` is empty -> `status="not_configured"` |
| **Exact Match Rule** | `in_database is True AND verified is True AND valid is True` -> `status="match"`; otherwise -> `status="no_match"` | `query_status == "ok"` -> `status="match"`; `query_status == "no_results"` -> `status="no_match"` |
| **Failure Mapping to `unavailable`** | HTTP 429/509 (rate limit), non-200 HTTP status, invalid JSON, missing/non-dict `results`, `Timeout`, `RequestException`, or `Exception` | HTTP 429/509 (rate limit), HTTP 401/403 (unauthorized), non-200 HTTP status, invalid JSON, `query_status == "invalid_key"`, unknown `query_status`, `Timeout`, `RequestException`, or `Exception` |
| **Caching (`service.py`)** | Key: `sha256(f"{normalized_url}:phishtank")`; TTL: `LOOKUP_CACHE_TTL_SECONDS` (default `3600`s); `unavailable` results are **not** cached | Key: `sha256(f"{normalized_url}:urlhaus")`; TTL: `LOOKUP_CACHE_TTL_SECONDS` (default `3600`s); `unavailable` results are **not** cached |
| **DB Record Fields (`ThreatIntelLookupRecord`)** | `investigation`, `source`, `queried_at`, `query_status`, `matched`, `source_record_id`, `response_summary` (JSON), `error` | Same |

---

## 8. MACHINE LEARNING
- **Datasets & Sizes (`ml/data/README.md`, `ml/artifacts/evaluation-v2.md`)**:
  - `PhiUSIIL_Phishing_URL_Dataset.csv` (UCI Dataset 967, CC BY 4.0, downloaded 18-Nov-2026): `235,795` raw rows.
  - `phishtank_online-valid.csv` (PhishTank verified online snapshot, 2013-05-28 to 2026-11-19): `43,638` raw rows.
  - URLhaus is **never** used for phishing labels.
  - Post-cleaning v2 dataset (`model-v2.json`): `179,790` total rows (`131,928` benign, `47,862` phishing).
    - Dropped during v2 prep: `20` parse failures, `35,097` shared-hosting rows excluded, `149` conflicted domains dropped.
- **Cleaning & Leakage Steps (`ml/training/prepare_data.py`)**:
  - PhiUSIIL label conversion: `1` (legitimate) -> `0` (benign), `0` (phishing) -> `1` (phishing).
  - PhishTank filter: `verified == "yes"` and `online == "yes"` -> `label = 1`.
  - Parse URLs with `parse_url`; drop parse failures and empty `registered_domain`.
  - Exclude private-PSL shared-hosting domains (`_PRIVATE_EXTRACTOR(hostname).suffix != public_suffix`).
  - Leakage audit on raw URLs (documented in `docs/04_ML_DATA_SPEC.md`: 100.0% of PhiUSIIL benign URLs were bare `https://www.<domain>` homepages vs varied phishing paths/schemes) -> model uses lowercase `registered_domain` only (`model_text`).
  - Deduplicate exact raw URLs, then deduplicate `(registered_domain, label)` pairs, then drop conflicted domains appearing in both classes.
- **Split Method & Proportions (`ml/training/prepare_data.py`)**:
  - Hold out newest `10%` of PhishTank records (by `collected_at`) as `recent_test` (`499` rows in v2).
  - Remaining domains split deterministically by `int(sha256(registered_domain)[:8], 16) % 100`: `< 70` -> `train` (`70%`, `125,323` rows), `70–84` -> `validation` (`15%`, `27,077` rows), `>= 85` -> `test` (`15%`, `26,891` rows). Zero domain overlap across splits.
- **Feature Construction (`apps/ml_engine/predict.py`)**:
  - `build_row(parsed)` returns `[parsed.registered_domain.lower()]` (matching `model_text` in training).
- **Candidate Models Compared (`ml/training/train.py`)**:
  1. `logistic_regression`: `TfidfVectorizer(analyzer="char", ngram_range=(2, 5), max_features=100000)` + `LogisticRegression(class_weight="balanced", random_state=42, max_iter=1000)`.
  2. `random_forest`: `FunctionTransformer(extract_domain_features_matrix)` (9 `DOMAIN_FEATURE_NAMES`: `length`, `digit_count`, `digit_ratio`, `hyphen_count`, `dot_count`, `char_entropy`, `longest_digit_run`, `longest_consonant_run`, `unique_char_ratio`) + `RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_leaf=5, class_weight="balanced", random_state=42)`.
  3. `dummy_baseline`: `DummyClassifier(strategy="most_frequent")`.
- **Selected Model & Threshold Selection**:
  - Selected by highest validation PR-AUC: `logistic_regression`.
  - v1 threshold (`0.5579`): chosen on validation split by maximizing F1 (`find_best_threshold`).
  - v2 threshold (`0.777116611407323`): chosen on validation split only as lowest threshold achieving `TARGET_PRECISION = 0.90` (`find_precision_threshold`).

- **v2 Metrics Tables (copied verbatim from `ml/artifacts/evaluation-v2.md`)**:

| Source | Label | Split | Count |
|---|---|---|---|
| phishtank | 1 | recent_test | 499 |
| phishtank | 1 | test | 694 |
| phishtank | 1 | train | 3117 |
| phishtank | 1 | validation | 680 |
| phiusiil | 0 | test | 19851 |
| phiusiil | 0 | train | 92262 |
| phiusiil | 0 | validation | 19815 |
| phiusiil | 1 | test | 6346 |
| phiusiil | 1 | train | 29944 |
| phiusiil | 1 | validation | 6582 |

| Model | Val PR-AUC | Val ROC-AUC | Val Accuracy | Val F1 |
|---|---|---|---|---|
| Logistic Regression (Char TF-IDF) | 0.7363 | 0.8358 | 0.7890 | 0.6315 |
| Random Forest (Domain Features) | 0.4901 | 0.6616 | 0.6865 | 0.4451 |
| DummyClassifier (Most Frequent) | 0.2682 | 0.5000 | 0.7318 | 0.0000 |

| Target Prec | Reached | Threshold | Val Prec | Val Rec | Test Prec | Test Rec | Test FP | Test FPR | Recent Rec | Sanity Flagged |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.80 | Yes | 0.6807 | 0.8001 | 0.4822 | 0.8017 | 0.4922 | 857 | 0.0432 | 0.7836 | 3/14 |
| 0.90 | Yes | 0.7771 | 0.9001 | 0.3872 | 0.8967 | 0.4006 | 325 | 0.0164 | 0.7174 | 1/14 |
| 0.95 | Yes | 0.8444 | 0.9501 | 0.3202 | 0.9404 | 0.3294 | 147 | 0.0074 | 0.6493 | 1/14 |

| Split | Accuracy | Precision | Recall | F1 | PR-AUC | ROC-AUC |
|---|---|---|---|---|---|---|
| Validation | 0.8241 | 0.9001 | 0.3872 | 0.5415 | 0.7363 | 0.8358 |
| Test | 0.8310 | 0.8967 | 0.4006 | 0.5538 | 0.7354 | 0.8385 |
| Recent PhishTank (10%) | 0.7174 | 1.0000 | 0.7174 | 0.8355 | 0.0000 | 0.0000 |

- Test Confusion Matrix (v2): `[[TN=19526, FP=325], [FN=4220, TP=2820]]`

| Source | Phishing Count | TP | Recall |
|---|---|---|---|
| phiusiil | 6346 | 2472 | 0.3895 |
| phishtank | 694 | 348 | 0.5014 |

| TLD | Count | Accuracy | Precision | Recall | F1 | PR-AUC |
|---|---|---|---|---|---|---|
| `.com` | 13621 | 0.7982 | 0.8399 | 0.2066 | 0.3316 | 0.5743 |
| `.org` | 2685 | 0.9285 | 0.9091 | 0.0498 | 0.0943 | 0.3385 |
| `.uk` | 927 | 0.9493 | 1.0000 | 0.0408 | 0.0784 | 0.2008 |
| `.net` | 866 | 0.7448 | 0.8202 | 0.2626 | 0.3978 | 0.6301 |
| `.de` | 543 | 0.8490 | 0.8889 | 0.0899 | 0.1633 | 0.4057 |
| `.au` | 449 | 0.9131 | 0.0000 | 0.0000 | 0.0000 | 0.1943 |
| `.it` | 300 | 0.9200 | 1.0000 | 0.0769 | 0.1429 | 0.2266 |
| `.jp` | 291 | 0.9656 | 1.0000 | 0.1667 | 0.2857 | 0.4535 |
| `.nl` | 289 | 0.8858 | 1.0000 | 0.0571 | 0.1081 | 0.2856 |
| `.ru` | 268 | 0.6828 | 0.7802 | 0.5221 | 0.6256 | 0.7633 |

- **v1 Metrics Tables (copied verbatim from `ml/artifacts/evaluation.md`)**:

| Model | Val PR-AUC | Val ROC-AUC | Val Accuracy | Val F1 |
|---|---|---|---|---|
| Logistic Regression (Char TF-IDF) | 0.7188 | 0.8325 | 0.7917 | 0.6177 |
| Random Forest (Domain Features) | 0.4614 | 0.6592 | 0.6854 | 0.4287 |
| DummyClassifier (Most Frequent) | 0.2518 | 0.5000 | 0.7482 | 0.0000 |

| Split | Accuracy | Precision | Recall | F1 | PR-AUC | ROC-AUC |
|---|---|---|---|---|---|---|
| Validation | 0.8166 | 0.6436 | 0.6085 | 0.6256 | 0.7188 | 0.8325 |
| Test | 0.8181 | 0.6315 | 0.6104 | 0.6208 | 0.7144 | 0.8349 |

- Test Confusion Matrix (v1): `[[TN=17579, FP=2282], [FN=2496, TP=3911]]`

| TLD | Count | Accuracy | Precision | Recall | F1 | PR-AUC |
|---|---|---|---|---|---|---|
| `.com` | 13392 | 0.7813 | 0.5254 | 0.4677 | 0.4949 | 0.5582 |
| `.org` | 2683 | 0.9385 | 0.8269 | 0.2161 | 0.3426 | 0.3691 |
| `.uk` | 924 | 0.9535 | 0.7143 | 0.1087 | 0.1887 | 0.2159 |
| `.net` | 853 | 0.7011 | 0.5154 | 0.6302 | 0.5671 | 0.6221 |
| `.de` | 538 | 0.8587 | 0.5789 | 0.2683 | 0.3667 | 0.4046 |
| `.au` | 449 | 0.9042 | 0.1667 | 0.0256 | 0.0444 | 0.1928 |
| `.it` | 294 | 0.9286 | 0.4000 | 0.1000 | 0.1600 | 0.1987 |
| `.jp` | 291 | 0.9691 | 0.8000 | 0.3333 | 0.4706 | 0.4134 |
| `.nl` | 288 | 0.8715 | 0.3333 | 0.0882 | 0.1395 | 0.2824 |
| `.ru` | 261 | 0.5900 | 0.5524 | 0.8992 | 0.6844 | 0.7608 |

- **`ml/artifacts/model-v2.json` Metadata**:
  - `model_name`: `"logistic_regression"`, `version`: `"v2"`, `trained_at`: `"2026-11-25T08:50:07.958208+00:00"`, `python_version`: `"3.14.4 (tags/v3.14.4:23116f9, Apr  7 2026, 14:10:54) [MSC v.1944 64 bit (AMD64)]"`, `sklearn_version`: `"1.9.1"`, `numpy_version`: `"2.5.5"`, `threshold`: `0.777116611407323`, `input_type`: `"list of registered-domain strings"`, `dataset_csv_sha256`: `"95a5d13499e7ff57209916e73cf405cb9c4cdc97c3d3f34246a075c4af022e51"`.
- **v1 vs v2 Comparison & Known Weaknesses**:
  - v2 adds PhishTank verified phishing data, excludes private-PSL shared-hosting domains, and raises threshold from `0.5579` (F1-max) to `0.7771` (90% precision target).
  - Sanity domain false positives dropped from `8/14` in v1 (`google.com`, `youtube.com`, `microsoft.com`, `amazon.com`, `linkedin.com`, `irctc.co.in`, `sbi.co.in`, `paytm.com`) to `1/14` in v2 (`google.com` at `0.8637`, `11.66` points).
  - Test precision rose from `0.6315` (v1) to `0.8967` (v2), while test recall dropped from `0.6104` to `0.4006`.
  - Recent PhishTank recall: `0.8437` (v1) vs `0.7174` (v2).
  - Known weaknesses: domain-only scope (mostly TLD/ending signal; weak on `.com` recall `0.2066`), cannot detect path-based phishing on shared hosting, skipped for IP-address hosts, still flags `google.com`.

---

## 9. RISK ENGINE
- **Scoring Rules (`apps/risk_engine/rules.py`)**:

| Group | Severity Points | Group Cap |
|---|---|---|
| `obfuscation + brand` | `high`: `15`, `medium`: `8`, `low`: `3`, `info`: `0` | `30` |
| `lexical` | `high`: `5`, `medium`: `5`, `low`: `2`, `info`: `0` | `20` |
| `ml` | `0.0` if `score < threshold`; else `min(30.0, 30.0 * (score - threshold) / (1.0 - threshold))` | `30.0` |
| `dns + rdap + redirect` | `high`: `10`, `medium`: `6`, `low`: `2`, `info`: `0` | `20` |
| `intel` | Any `flagged` forces `score >= 90` (`INTEL_OVERRIDE_MIN_SCORE = 90`) and `level = "high"` | n/a |

- **Score Bounds & Bands**: `MIN_SCORE = 0`, `MAX_SCORE = 100`, `MIN_COVERAGE_RATIO = 0.5`; `BAND_LOW_MAX = 24`, `BAND_MEDIUM_MIN = 25`, `BAND_MEDIUM_MAX = 59`, `BAND_HIGH_MIN = 60`.
- **Level Decision Order (`apps/risk_engine/engine.py`)**:
  1. **Intel override**: any `intel` finding with `status == "flagged"` -> `level = "high"`, `score = max(base_score, 90)`.
  2. **Coverage check**: `checks_total` = findings with `status != "not_run"`; `checks_completed` = findings with `status in ("flagged", "clear")`. If `checks_total == 0` or `checks_completed < checks_total * 0.5` -> `level = "inconclusive"`, `score = None`.
  3. **Score bands**: `base_score >= 60` -> `"high"`; `>= 25` -> `"medium"`; else -> `"low_observed"`.
  4. **Unavailable critical check**: if `level == "low_observed"` and any `intel` or `ml` finding has `status == "unavailable"` -> `level = "inconclusive"` (score still returned).
- **Exact Level Names**: `"high"` (`"High risk"`), `"medium"` (`"Medium risk"`), `"low_observed"` (`"Low observed risk"`), `"inconclusive"` (`"Inconclusive"`).
- **Summary & Reasons**:
  - `reasons`: all `explanation` strings from `flagged` findings (plus coverage note or unavailable `intel`/`ml` note if `inconclusive`, or `"No suspicious indicators identified across completed checks."` if `low_observed` with no flagged findings).
  - `summary`: formatted using `WORDING_*` constants and `(score {score}/100)` (or coverage/unavailable message for `inconclusive`).

---

## 10. SECURITY AND PRIVACY
- **NEVER-OPEN Enforcement**:
  - `apps/url_analyzer/defang.py` (`defang_url`) converts `http`/`https` -> `hxxp`/`hxxps` and replaces `.` in host with `[.]`.
  - `apps/analysis/templatetags/defang.py` exposes `|defang` filter; templates render submitted URLs and hostnames inside `<code>...</code>` plain text with no `<a href>`, `src`, `action`, `formaction`, `target="_blank"`, `<iframe>`, `|safe`, or `urlize`.
  - Tests verifying NEVER-OPEN: `apps/analysis/tests/test_views.py`, `apps/analysis/tests/test_history.py`, `apps/analysis/tests/test_redirect_views.py`, `apps/dashboard/tests/test_dashboard.py`, `apps/reports/tests/test_reports.py`, `apps/reports/tests/test_pdf.py`, `apps/url_analyzer/tests/test_defang.py`.
- **Redirect Checker Guards (`apps/url_analyzer/redirect_guard.py`, `redirect_fetch.py`, `redirects.py`)**:
  - Off by default (`ENABLE_REDIRECT_CHECK=False`).
  - Allowed schemes: `("http", "https")` only.
  - Allowed ports: `(80, 443)` only.
  - Blocked hostnames/IPs (on initial URL and every hop): `localhost` / `*.localhost`, loopback, private, link-local, multicast, reserved, unspecified, and any non-global IPv4/IPv6 (including IPv4-mapped IPv6).
  - DNS pinning: resolves via `socket.getaddrinfo`, validates all returned IPs, pins connection to `pinned_ip` while preserving `Host` header and TLS `server_hostname`/`assert_hostname`.
  - Hop limit & time budget: `REDIRECT_MAX_HOPS = 5`, `REDIRECT_TOTAL_BUDGET_SECONDS = 10` (per-hop `min(timeout, remaining)`).
  - Headers-only & proxy isolation: `HEAD` first (falling back to streaming `GET` on `405`/`501`), `allow_redirects=False`, `stream=True`, `verify=True`, `session.trust_env = False`, closes response without reading body.
- **Secret Handling**:
  - `.env` is read only in `config/settings.py` via `python-dotenv`; `.env` is git-ignored; secrets are never logged or returned in findings/reports.
- **Outbound Data by Feature**:
  - **PhishTank** (`ENABLE_PHISHTANK=True`): sends `parsed.normalized` URL to `checkurl.phishtank.com`.
  - **URLhaus** (`ENABLE_URLHAUS=True` + key): sends `parsed.normalized` URL to `urlhaus-api.abuse.ch`.
  - **DNS/RDAP** (`ENABLE_DNS_RDAP=True`): sends validated `registered_domain` only (not full URL) to system DNS resolver and `rdap.org`.
  - **Redirect Checker** (`ENABLE_REDIRECT_CHECK=True`): contacts submitted URL's host (and redirect targets) via HEAD/streaming GET for headers only.
- **Submit-Page Notice Text (`templates/analysis/submit.html`)**:
  - Always shown: `"URLs submitted for analysis are queried against third-party threat intelligence services (PhishTank and URLhaus). Do not submit private credentials or internal company URLs."`
  - Shown when `ENABLE_REDIRECT_CHECK=True`: `"Redirect checking is enabled: the server contacts the submitted URL's host to read redirect headers without downloading page content."`

---

## 11. REPORTS AND EXPORTS
- **HTML Report (`/report/<int:id>/`, `templates/reports/report.html`)**:
  - Print-friendly view with Back, Download JSON, and Print buttons (`no-print`), Header/Metadata, Overall Assessment (badge, score, coverage, summary, reasons, points breakdown), Threat Intelligence table, Local Findings, Domain Enrichment (if present), ML Prediction, Unavailable Checks, Parsed URL Components, Suggested Next Steps, and Limitations Notice.
- **PDF Report (`/report/<int:id>/pdf/`, `apps/reports/pdf.py` & `pdf_sections.py`)**:
  - Generated via `reportlab` (`A4`, built-in `Helvetica` / `Helvetica-Bold`, `Page N of M` footer).
  - Contains all canonical report sections using `submitted_url_defanged` only (`submitted_url_raw` is excluded), Latin-1 sanitized (`clean_pdf_text`) and XML-escaped (`esc`).
  - **How links are avoided**: uses plain `Paragraph` and `Table` flowables with XML-escaped plain text and defanged URLs; no `<link>`/`<a>` tags or PDF `/URI` / `/Link` annotations are emitted (verified in `test_pdf.py`).
- **JSON Export (`/report/<int:id>/json/`, `apps/reports/builder.py`)**:
  - Top-level keys: `title`, `report_id`, `generated_at`, `submitted_at`, `submitted_url_defanged`, `submitted_url_raw`, `parsed_components`, `assessment`, `local_findings`, `enrichment_findings`, `threat_intel`, `ml_prediction`, `unavailable_checks`, `limitations`, `suggested_next_steps`.
  - Nested keys:
    - `parsed_components`: `scheme`, `scheme_assumed`, `hostname`, `subdomain`, `registered_domain`, `suffix`, `port`, `path`, `query`, `is_ip_host`.
    - `assessment`: `level`, `level_label`, `badge_class`, `score`, `show_score`, `summary`, `reasons`, `points_breakdown` (`[{"group", "points"}]`), `coverage` (`{"completed", "total"}`).
    - `local_findings`: `[{"check_name", "severity", "explanation"}]`.
    - `enrichment_findings`: `[{"check_name", "severity", "explanation", "hops", "blocked_reason"}]`.
    - `threat_intel`: `[{"source", "source_name", "status", "matched", "source_record_id", "queried_at"}]`.
    - `ml_prediction`: `{"model_name", "model_version", "predicted_class", "label", "score", "threshold"}` or `null`.
    - `unavailable_checks`: `[{"name", "category", "explanation"}]`.

---

## 12. HISTORY AND DASHBOARD
- **History (`/history/`, `apps/analysis/history.py`, `forms.py`, `views.py`)**:
  - **Pagination**: `25` investigations per page (`Paginator(qs, 25)`), ordered newest first (`-submitted_at`, `-id`).
  - **Filters**:
    1. `q`: case-insensitive substring search across `submitted_url`, `parsed_urls__hostname`, and `parsed_urls__registered_domain`.
    2. `date_from`: `submitted_at__date__gte`.
    3. `date_to`: `submitted_at__date__lte`.
    4. `risk_level`: `overall_level` (`high`, `medium`, `low_observed`, `inconclusive`).
    5. `phishtank`: `match` (`threat_lookups__source="phishtank", matched=True`) or `no_match` (excludes `matched=True`).
    6. `urlhaus`: `match` or `no_match` for `source="urlhaus"`.
    7. `status`: `Investigation.status` (`completed`, `failed`).
    8. `ml_result`: `ml_predictions__predicted_class` (`phishing_like`, `benign`).
- **Dashboard (`/dashboard/`, `apps/dashboard/metrics.py`)**:
  - Includes notice: `"These figures describe the investigations stored in this tool. They are not a measure of how common phishing is in the real world."`
  - **Metrics & Computation**:
    1. `total_analyses`: `Investigation.objects.count()`.
    2. `risk_distribution`: `Investigation.objects.values("overall_level").annotate(cnt=Count("id"))` + percentage of total for all 4 levels.
    3. `threat_intel`: separate `ThreatIntelLookupRecord` counts for `source="phishtank", matched=True` and `source="urlhaus", matched=True` + percentage of total.
    4. `activity_over_time`: trailing `30` days (`timezone.localdate() - timedelta(days=29)`), daily `Investigation` counts + percentage relative to `max_count`.
    5. `top_domains`: top `10` non-empty `ParsedURLRecord.registered_domain` by `Count("id")` descending.
    6. `top_tlds`: top `10` non-empty `ParsedURLRecord.suffix` by `Count("id")` descending.
    7. `check_availability`: `FindingRecord.objects.values("check_name", "status").annotate(cnt=Count("id"))`, grouped by check prefix (`lexical`, `obfuscation`, `brand`, `intel`, `ml`, `dns`, `rdap`, `redirect`) with `flagged`, `clear`, `unavailable`, `not_run`, `total`.
    8. `ml_distribution`: `MLPredictionRecord.objects.values("predicted_class").annotate(cnt=Count("id"))` for `phishing_like` (`Phishing-like`), `benign` (`Not phishing-like`), and `unavailable` (`max(0, total - (phish + benign))`).

---

## 13. CONFIGURATION

| Environment Variable | Default (`config/settings.py`) | Purpose | Optional Feature Controlled |
|---|---|---|---|
| `DJANGO_SECRET_KEY` | `"django-insecure-phishing-assistant-default-dev-key-change-in-env"` | Django cryptographic signing key | Core Django |
| `DJANGO_DEBUG` | `"True"` (`True`) | Debug mode flag | Core Django |
| `DJANGO_ALLOWED_HOSTS` | `"127.0.0.1,localhost"` | Comma-separated allowed hostnames | Core Django |
| `ENABLE_PHISHTANK` | `"True"` (`True`) | Enable/disable PhishTank lookups | PhishTank threat intel |
| `PHISHTANK_APP_KEY` | `""` | Optional PhishTank API key | PhishTank threat intel |
| `PHISHTANK_USER_AGENT` | `"phishtank/assistant"` | Descriptive `User-Agent` header for PhishTank | PhishTank threat intel |
| `ENABLE_URLHAUS` | `"True"` (`True`) | Enable/disable URLhaus lookups | URLhaus threat intel |
| `URLHAUS_AUTH_KEY` | `""` | Required `Auth-Key` header for URLhaus | URLhaus threat intel |
| `ENABLE_DNS_RDAP` | `"False"` (`False`) | Enable/disable DNS & RDAP enrichment | Phase 12 DNS + RDAP |
| `ENABLE_REDIRECT_CHECK` | `"False"` (`False`) | Enable/disable controlled redirect checker | Phase 13 Redirect Checker |
| `EXTERNAL_TIMEOUT_SECONDS` | `"5"` (`5`) | Timeout in seconds for outbound HTTP/DNS calls | Threat intel, DNS/RDAP, Redirects |
| `MAX_URL_LENGTH` | `"2048"` (`2048`) | Maximum accepted submitted URL length | URL parser |
| `LOOKUP_CACHE_TTL_SECONDS` | `"3600"` (`3600`) | In-memory cache TTL for threat-intel lookups | Threat intel caching |

---

## 14. TESTING
- **Command Run**: `.\.venv\Scripts\python.exe manage.py test apps ml`
- **Result**: `Ran 196 tests in 2.540s` — `OK` (`System check identified no issues (0 silenced)`).
- **Test Count per File**:

| Test File | Test Count | Primary Category |
|---|---|---|
| `apps/analysis/tests/test_failures.py` | 6 | Failure / resilience |
| `apps/analysis/tests/test_history.py` | 13 | View / history + security |
| `apps/analysis/tests/test_isolation.py` | 2 | Security / network isolation |
| `apps/analysis/tests/test_redirect_views.py` | 4 | View / redirect integration + security |
| `apps/analysis/tests/test_services.py` | 6 | Service / integration |
| `apps/analysis/tests/test_views.py` | 15 | View / UI + security (no-open) |
| `apps/dashboard/tests/test_dashboard.py` | 5 | View / aggregation + security |
| `apps/ml_engine/tests/test_predict.py` | 7 | ML inference + parity |
| `apps/reports/tests/test_pdf.py` | 8 | Report / PDF + security (no links) |
| `apps/reports/tests/test_reports.py` | 8 | Report / HTML & JSON + security |
| `apps/risk_engine/tests/test_engine.py` | 11 | Unit / risk engine |
| `apps/threat_intel/tests/test_connectors.py` | 17 | Unit / failure (mocked HTTP) |
| `apps/threat_intel/tests/test_service.py` | 4 | Unit / caching & mapping |
| `apps/url_analyzer/tests/test_brand.py` | 5 | Unit / brand similarity |
| `apps/url_analyzer/tests/test_defang.py` | 7 | Unit / security (defanging) |
| `apps/url_analyzer/tests/test_domain_checks.py` | 8 | Unit / failure (mocked DNS/RDAP) |
| `apps/url_analyzer/tests/test_features.py` | 4 | Unit / ML features |
| `apps/url_analyzer/tests/test_lexical.py` | 9 | Unit / lexical heuristics |
| `apps/url_analyzer/tests/test_obfuscation.py` | 9 | Unit / obfuscation heuristics |
| `apps/url_analyzer/tests/test_parser.py` | 13 | Unit / parser & validation |
| `apps/url_analyzer/tests/test_redirects.py` | 16 | Unit / security (SSRF/DNS pinning) |
| `ml/training/tests/test_prepare_data.py` | 12 | ML data prep |
| `ml/training/tests/test_train.py` | 7 | ML training & evaluation |
| **Total** | **196** | — |

- **Network Isolation**:
  - `config/settings.py` forces `ENABLE_DNS_RDAP = False` and `ENABLE_REDIRECT_CHECK = False` whenever `"test" in sys.argv`.
  - All external calls (`requests.post`, `requests.get`, `requests.Session.request`, `dns.resolver.Resolver`, `socket.getaddrinfo`) are mocked with `unittest.mock.patch`.
  - `test_isolation.py` asserts `ENABLE_DNS_RDAP` and `ENABLE_REDIRECT_CHECK` are `False` and `analyse_url` never calls `socket.getaddrinfo` or `requests.Session.request`.
- **Summary of `docs/TEST_REPORT.md` (38 total manual cases: 12 completed, 26 remaining)**:
  - **1. Benign URLs (4/7 completed, 19-Nov-2026, model v1)**:
    - `hxxps://www[.]google[.]com/` -> `Low observed risk`, score `15`, PhishTank/URLhaus no match, ML `Phishing-like (0.7757)` (v2 note: `12/100`).
    - `www[.]google[.]com` -> `Low observed risk`, score `15`, PhishTank/URLhaus no match, ML `Phishing-like (0.7757)`, scheme assumed.
    - `hxxps://www[.]youtube[.]com/` -> `Low observed risk`, score `2`, no matches.
    - `hxxps://in[.]pinterest[.]com/` -> `Low observed risk`, score `0`, no matches, ML `Not phishing-like`.
  - **2. Suspicious-but-Benign URLs (0/5 completed)**.
  - **3. Suspicious & Known Phishing URLs (3/6 completed, 19-Nov-2026, model v1)**:
    - `hxxps://secure-login-verify-83921[.]xyz/account/update` -> `Medium risk`, score `35`, no matches, ML `Phishing-like (0.9978, 30 pts)`.
    - `hxxps://paypal[.]com[.]example-login[.]com/verify` -> `Medium risk`, score `43`, no matches, ML `Phishing-like (0.8980, 23 pts)`.
    - `hxxps://orange-1[.]vercel[.]app/` -> `High risk`, score `90`, `PhishTank match (record 9487360)`, ML `Not phishing-like (0.3036)`.
  - **4. URLhaus Malware URLs (0/4 completed)**.
  - **5. Unseen URLs (0/4 completed)**.
  - **6. Service-Failure Cases (0/4 completed)**.
  - **7. Controlled Redirect Checker (5/8 completed, 18-Dec-2026, model v2)**:
    - `hxxps://example[.]com/` -> `Low observed risk`, score `0`, no matches, ML `Not phishing-like (0.2442)`, redirect clear 0 hops.
    - `hxxp://127[.]0[.]0[.]1/login` -> `Low observed risk`, score `5`, no matches, ML `Not applicable (IP host)`, `lexical.ip_host (5 pts)`, redirect skipped.
    - `hxxp://192[.]168[.]1[.]1/` -> `Low observed risk`, score `5`, no matches, ML `Not applicable (IP host)`, `lexical.ip_host (5 pts)`, redirect skipped.
    - `hxxp://github[.]com/` -> `Low observed risk`, score `0`, no matches, ML `Not phishing-like (0.4208)`, same-domain 1 hop `http -> https (301)`.
    - `hxxp://google[.]com/` -> `Low observed risk`, score `12`, no matches, ML `Phishing-like (0.8637, 12 pts)`, same-domain 1 hop `(301)`.

---

## 15. BUILD HISTORY
- **Full `git log --date=short --pretty=format:"%ad | %h | %s"`**:
```text
2026-12-21 | ad98262 | Update root README
2026-12-21 | 472c783 | Refactor: meet 200-line file and 30-line function limits (no behaviour change)
2026-12-21 | 5d60545 | Docs: final test report and repo audit
2026-12-18 | 8ed1967 | Update root README
2026-12-18 | 720e49a | Phase 13: redirect checker, skip ML for IP hosts
2026-11-25 | e4fff9d | Update root README
2026-11-25 | bf136b5 | Docs: complete README training steps and fix stale notes
2026-11-25 | 88e3823 | Update root README
2026-11-25 | eafee05 | Docs: update README and test report for model v2 and Phase 12
2026-11-25 | c9c6759 | PDF report: consistent wording and labels
2026-11-25 | ae69391 | Reports: PDF download replaces View report
2026-11-25 | c82c358 | Phase 12: brand similarity, DNS and RDAP enrichment; isolate tests from network flags
2026-11-25 | 1b2d51c | Activate model v2 in the app
2026-11-25 | d2114c0 | ML v2: PhishTank data, shared-hosting exclusion, precision-based threshold
2026-11-24 | 303efe6 | Show full project README on the repository front page
2026-11-24 | bef5ed3 | Add root README pointing to project documentation
2026-11-24 | 42c4f16 | Phase 16: failure tests, README and test report
2026-11-24 | 14894e9 | Fix: History table fits without scrolling
2026-11-24 | 78b2304 | UI: compact result page buttons on one line
2026-11-24 | 2690e9f | Phase 15: reports
2026-11-24 | 7b8d9c3 | Display Task: Unified Date and Time Formatting
2026-11-24 | 9e5f85f | Phase 14: dashboard
2026-11-24 | d2bb4c3 | Phase 11: history with search and filters
2026-11-19 | bc69a1d | Polish: result page wording and HTTPS finding
2026-11-19 | 26a1c5a | Phase 10: submit and result pages
2026-11-19 | e5792dc | Fix: PhishTank match requires valid=true
2026-11-19 | ad65275 | Phase 9: orchestrator and persistence
2026-11-19 | 1caf4b0 | Phase 8: risk engine
2026-11-19 | ac6489a | Phase 7: threat-intelligence lookups
2026-11-19 | 63ce508 | Phase 6: model inference; fix test discovery
2026-11-18 | 55bc3cb | Phase 5: train and evaluate domain-only phishing model
2026-11-18 | 0fb644c | Phase 4: dataset preparation (registered-domain model)
2026-11-18 | d8a1851 | Pin pandas below 3 and update agent rules
2026-11-17 | b054eb7 | Phase 3: obfuscation checks
2026-11-17 | 36a078b | Phase 2: lexical features and warnings
2026-11-17 | e785355 | Phase 1: URL parsing and defanging
2026-11-17 | 8d42cb0 | Phase 0: project foundation
2026-11-17 | b653689 | Add project spec and agent rules
```

- **Phase-to-Commit Mapping (`docs/08_BUILD_PLAN.md`)**:

| Phase | Delivered | Commit(s) |
|---|---|---|
| Pre-0 | Project spec, docs, and agent rules | `b653689` |
| Phase 0 | Django `config`, `core/types.py`, `base.html`, `style.css`, placeholder `/` | `8d42cb0` |
| Phase 1 | `parser.py` (`parse_url`, `InvalidURLError`), `defang.py`, `constants.py`, tests | `e785355` |
| Phase 2 | `features.py` (`FEATURE_NAMES`, `extract_features`), `lexical.py`, tests | `36a078b` |
| Phase 3 | `obfuscation.py` (`check_obfuscation`), tests | `b054eb7` |
| Phase 4 | `prepare_data.py`, `ml/data/README.md`, registered-domain leakage fix, pandas `<3` pin | `d8a1851`, `0fb644c` |
| Phase 5 | `train.py`, `evaluate.py`, `build_row`, `model-v1.*`, `evaluation.md` | `55bc3cb` |
| Phase 6 | `ml_engine/predict.py` (`predict`, `load_model`, `ModelUnavailable`), test discovery fix | `63ce508` |
| Phase 7 | `phishtank.py`, `urlhaus.py`, `threat_intel/service.py` (cache + `to_findings`), `valid=true` fix | `ac6489a`, `e5792dc` |
| Phase 8 | `risk_engine/rules.py`, `risk_engine/engine.py` (`assess`), tests | `1caf4b0` |
| Phase 9 | `analysis/models.py`, `0001_initial.py`, `services.py`, `runners.py`, `persistence.py` | `ad65275` |
| Phase 10 | Submit & Result pages, `forms.py`, `templatetags/defang.py`, no-open tests, wording polish | `26a1c5a`, `bc69a1d` |
| Phase 11 | `/history/` search, 7 filters, 25-per-page pagination, layout & date formatting fixes | `d2bb4c3`, `7b8d9c3`, `14894e9` |
| Phase 12 | `brand.py` (32 brands), `domain_checks.py` (DNS/RDAP), test network isolation | `c82c358` |
| Phase 13 | `redirects.py`, `redirect_guard.py`, `redirect_fetch.py`, skip ML on IP hosts | `720e49a` |
| Phase 14 | `apps/dashboard/*`, 7 ORM-aggregated metrics, HTML/CSS bars | `9e5f85f` |
| Phase 15 | `apps/reports/*` (HTML, JSON, ReportLab PDF), PDF label/button polish | `2690e9f`, `ae69391`, `c9c6759` |
| Phase 16 | Failure tests, `README.md`, `docs/TEST_REPORT.md`, ML v2 upgrade, 200/30-line refactor | `42c4f16`, `d2114c0`, `1b2d51c`, `eafee05`, `bf136b5`, `5d60545`, `472c783`, `ad98262` |

---

## 16. PROBLEMS FOUND AND FIXED
1. **Structural Leakage in Raw PhiUSIIL Dataset** (`0fb644c`, `docs/04_ML_DATA_SPEC.md`):
   - *Cause*: 100.0% of benign PhiUSIIL URLs were bare `https://www.<domain>` homepages while phishing URLs had paths/subdomains/HTTP, causing full-URL models to learn structural shortcuts.
   - *Fix*: Restricted ML input (`model_text` / `build_row`) to lowercase `registered_domain` only and used deterministic SHA-256 domain splitting.
2. **PhishTank `valid` Field Ignored** (`e5792dc`, `docs/TEST_REPORT.md`):
   - *Cause*: PhishTank returned `in_database=True, verified=True, valid=False` for `google.com`, which was mistakenly treated as a match (forcing score 90 / High risk).
   - *Fix*: Required `in_database and verified and valid` in `phishtank.py` (`_handle_response`).
3. **ML v1 Popular-Domain False Positives & Shared-Hosting Noise** (`d2114c0`, `1b2d51c`):
   - *Cause*: v1 used an F1-maximizing threshold (`0.5579`) on PhiUSIIL alone, flagging `8/14` popular sanity domains and scoring shared-hosting domains (`vercel.app`).
   - *Fix*: Trained v2 with PhishTank verified data, excluded private-PSL shared hosting, and selected threshold `0.7771` on validation for `>= 0.90` precision (dropping sanity FPs to `1/14`).
4. **ML Run on IP-Address Hosts** (`720e49a`, `apps/analysis/runners.py`):
   - *Cause*: Domain-only TF-IDF model produced meaningless scores for IPv4/IPv6 hosts.
   - *Fix*: `run_ml` skips `predict()` when `parsed.is_ip_host` is `True` and records `ml.prediction` with `status="not_run"`.
5. **Test Network Flag Leakage** (`c82c358`, `config/settings.py`):
   - *Cause*: Enabling `ENABLE_DNS_RDAP=True` or `ENABLE_REDIRECT_CHECK=True` in `.env` could cause test runs to attempt real outbound calls.
   - *Fix*: `config/settings.py` forces both flags `False` when `"test" in sys.argv`, verified by `test_isolation.py`.
6. **Pandas 3.x Policy Block on Windows** (`d8a1851`, `docs/04_ML_DATA_SPEC.md`):
   - *Cause*: Windows application-control policy blocked pandas 3.x binaries.
   - *Fix*: Pinned `pandas>=2.3,<3` in `requirements.txt` and used stdlib `csv` in `ml/training/prepare_data.py`.
7. **History Table Horizontal Scrolling & Result Button Wrapping** (`14894e9`, `78b2304`):
   - *Cause*: Wide URLs/actions caused History table overflow and multi-line buttons on Result.
   - *Fix*: Added fixed `<colgroup>` widths in `history.html` and compact single-line action buttons in `result.html`.
8. **File/Function Size Limit Refactor** (`472c783`):
   - *Cause*: Several modules grew past 200 lines or 30-line functions across phases 11–15.
   - *Fix*: Split helpers into `runners.py`, `persistence.py`, `history.py`, `redirect_guard.py`, `redirect_fetch.py`, `pdf_sections.py` without changing behaviour.

---

## 17. METRICS
- **Lines of Code**:
  - Application code (`apps/`, `ml/`, `config/`, excluding `tests/` and `migrations/`): `4,147` lines.
  - Test code (`apps/*/tests/`, `ml/training/tests/`): `3,753` lines.
- **Files per Top-Level Folder** (excluding `.venv`, `__pycache__`, `.git`, `ml/data/raw`, `ml/data/processed`):

| Folder | File Count |
|---|---|
| `.agents/` | 3 |
| `apps/` | 79 |
| `config/` | 4 |
| `docs/` | 9 |
| `ml/` | 15 |
| `static/` | 2 |
| `templates/` | 6 |

- **Number of Templates**: `6` (`base.html`, `analysis/submit.html`, `analysis/result.html`, `analysis/history.html`, `dashboard/dashboard.html`, `reports/report.html`).
- **Number of Check Types (`check_name` values)**: `19` distinct active/fallback check names (`lexical.url_length`, `lexical.subdomain_count`, `lexical.ip_host`, `lexical.suspicious_keywords`, `lexical.at_symbol`, `lexical.https_scheme`, `lexical.error`, `obfuscation.percent_encoding`, `obfuscation.userinfo_deception`, `obfuscation.repeated_separators`, `obfuscation.non_ascii_punycode`, `obfuscation.excessive_subdomains`, `obfuscation.brand_mismatch`, `obfuscation.error`, `brand.similarity`, `brand.error`, `intel.phishtank`, `intel.urlhaus`, `intel.service`, `ml.prediction`, `dns.records`, `rdap.domain_age`, `redirect.chain`, `redirect.blocked` — `24` including runner error/blocked variants).
- **Number of Brands**: `32` in `BRAND_DOMAINS` (`12` Indian + `20` global).
- **Measured `analyse_url` Time (5 sample URLs, in-memory SQLite, all network features off)**:

| Sample URL | Time (ms) | Level | Score | Notes |
|---|---|---|---|---|
| `https://www.google.com/` | `2385.13` | `low_observed` | `12` | Cold run (loads `model-v2.joblib` + `tldextract` PSL) |
| `https://paypal.com.example-login.com/verify` | `6.27` | `medium` | `35` | Warm run |
| `https://trusted-site.com@fake-login.net/` | `4.75` | `medium` | `41` | Warm run |
| `http://192.168.1.1/login` | `2.73` | `low_observed` | `7` | Warm run (ML skipped for IP host) |
| `https://secure-login-verify-83921.xyz/account/update` | `7.25` | `medium` | `35` | Warm run |

---

## 18. KNOWN LIMITATIONS AND DEVIATIONS
- **From `README.md` Known Limitations**:
  1. **v2 ML Model Scope**: Evaluates lexical features from registered domain only (mostly ending signal, weak on `.com`); catches ~40% of test phishing and ~72% of recent PhishTank domains; misses path-based phishing on shared hosting (`vercel.app`, `firebaseapp.com`); capped at 30 points.
  2. **IP-Address Hosts and ML**: ML is skipped (`not_run`) for IP-address hosts.
  3. **Popular Domain False Positives**: v2 still scores `google.com` at ~`0.86` (~12 points).
  4. **Threat Intelligence Coverage**: Only covers URLs listed in PhishTank/URLhaus; no match does not mean benign; URLhaus is malware intelligence, not phishing.
  5. **Optional Modules**: DNS/RDAP (`ENABLE_DNS_RDAP=False`) and Redirect Checker (`ENABLE_REDIRECT_CHECK=False`) are off by default.
  6. **Timezone**: All displayed timestamps are UTC.
  7. **History Date Filtering**: `<input type="date">` pickers follow host browser regional format.
  8. **Code Size Limits**: Test files exceed 200 lines / 30-line functions due to fixtures (`test_views.py` 402 lines, `test_history.py` 293, `test_dashboard.py` 293, `test_redirects.py` 280, `test_reports.py` 249, `test_connectors.py` 233, `test_engine.py` 222); app code obeys limits.
- **Observed Deviations from `AGENTS.md` / `docs/` Spec**:
  1. **Inline style in `templates/analysis/result.html` (line 30)**: `style="width: {{ investigation.score }}%;"` on `.score-fill` (violates `AGENTS.md` Rule 2 / `docs/06_UI_GUIDELINES.md` "No inline styles").
  2. **Report URL paths**: `docs/03_ARCHITECTURE.md` specifies `/analysis/<id>/report/` and `/analysis/<id>/report.json`; actual routes in `config/urls.py` + `apps/reports/urls.py` are `/report/<id>/`, `/report/<id>/json/`, and `/report/<id>/pdf/`.
  3. **Python version**: `AGENTS.md` / `docs/02_TECH_STACK.md` state Python `3.12`; actual `.venv` runs Python `3.14.4`.
  4. **Lexical URL length threshold mismatch in `README.md`**: `README.md` line 12 states `> 75 characters`, whereas `apps/url_analyzer/constants.py` sets `LEXICAL_MAX_URL_LENGTH = 100`.
  5. **Threat-intel cache implementation**: `apps/threat_intel/service.py` uses an in-memory Python dict `_CACHE` instead of Django's `LocMemCache` (`docs/02_TECH_STACK.md`) in order to satisfy the plain-Python no-Django-imports rule.
  6. **History `no_match` filter (`apps/analysis/history.py`)**: `filter_by_intel(..., "no_match")` excludes investigations with `matched=True` rather than requiring `query_status="no_match"` (so `unavailable` or `not_configured` records are also included).

---

## 19. REPOSITORY STRUCTURE
- **Folder Tree to Depth 3** (excluding `.venv`, `__pycache__`, `.git`, `ml/data/raw`, `ml/data/processed`):
```text
.agents/
  rules/
    ml-data.md
    security.md
    ui-style.md
apps/
  analysis/
    migrations/
      0001_initial.py
      __init__.py
    templatetags/
      __init__.py
      dates.py
      defang.py
    tests/
      __init__.py
      test_failures.py
      test_history.py
      test_isolation.py
      test_redirect_views.py
      test_services.py
      test_views.py
    __init__.py
    apps.py
    forms.py
    history.py
    models.py
    persistence.py
    runners.py
    services.py
    urls.py
    views.py
  core/
    __init__.py
    types.py
  dashboard/
    tests/
      __init__.py
      test_dashboard.py
    __init__.py
    apps.py
    metrics.py
    urls.py
    views.py
  ml_engine/
    tests/
      __init__.py
      test_predict.py
    __init__.py
    predict.py
  reports/
    tests/
      __init__.py
      test_pdf.py
      test_reports.py
    __init__.py
    apps.py
    builder.py
    pdf.py
    pdf_sections.py
    urls.py
    views.py
  risk_engine/
    tests/
      __init__.py
      test_engine.py
    __init__.py
    engine.py
    rules.py
  threat_intel/
    tests/
      __init__.py
      test_connectors.py
      test_service.py
    __init__.py
    phishtank.py
    service.py
    urlhaus.py
  url_analyzer/
    tests/
      __init__.py
      test_brand.py
      test_defang.py
      test_domain_checks.py
      test_features.py
      test_lexical.py
      test_obfuscation.py
      test_parser.py
      test_redirects.py
    __init__.py
    brand.py
    constants.py
    defang.py
    domain_checks.py
    features.py
    lexical.py
    obfuscation.py
    parser.py
    redirect_fetch.py
    redirect_guard.py
    redirects.py
  __init__.py
config/
  __init__.py
  settings.py
  urls.py
  wsgi.py
docs/
  01_PROJECT_SPEC.md
  02_TECH_STACK.md
  03_ARCHITECTURE.md
  04_ML_DATA_SPEC.md
  05_SECURITY_RULES.md
  06_UI_GUIDELINES.md
  07_CODING_RULES.md
  08_BUILD_PLAN.md
  TEST_REPORT.md
ml/
  artifacts/
    evaluation-v2.md
    evaluation.md
    model-v1.joblib
    model-v1.json
    model-v2.joblib
    model-v2.json
  data/
    processed/ (excluded)
    raw/ (excluded)
    README.md
  training/
    tests/
      __init__.py
      test_prepare_data.py
      test_train.py
    __init__.py
    evaluate.py
    prepare_data.py
    train.py
  __init__.py
static/
  css/
    style.css
  js/
    app.js
templates/
  analysis/
    history.html
    result.html
    submit.html
  dashboard/
    dashboard.html
  reports/
    report.html
  base.html
.env
.env.example
.gitignore
AGENTS.md
db.sqlite3
manage.py
README.md
requirements.txt
START_HERE.md
```
- **Contents of `docs/`**:
  - `01_PROJECT_SPEC.md`
  - `02_TECH_STACK.md`
  - `03_ARCHITECTURE.md`
  - `04_ML_DATA_SPEC.md`
  - `05_SECURITY_RULES.md`
  - `06_UI_GUIDELINES.md`
  - `07_CODING_RULES.md`
  - `08_BUILD_PLAN.md`
  - `TEST_REPORT.md`

---

## 20. FUTURE WORK
- **Optional Enrichment Modules (built, disabled by default in `.env`)**:
  - DNS/RDAP domain-age enrichment (`ENABLE_DNS_RDAP=False`).
  - Controlled HTTP redirect checker (`ENABLE_REDIRECT_CHECK=False`).
- **Deferred Models (`docs/03_ARCHITECTURE.md`)**:
  - `DomainEnrichmentRecord` and `ReportRecord` ("only if needed"; not created).
- **Optional ML Comparison (`docs/04_ML_DATA_SPEC.md`)**:
  - `HistGradientBoosting` comparison (not included in `train.py`).
- **Post-v1 Out-of-Scope Items (`docs/01_PROJECT_SPEC.md`, `docs/02_TECH_STACK.md`)**:
  - User accounts/login and multi-user permissions.
  - Browser extension, public API / Django REST Framework.
  - HTML/screenshot/JavaScript/file inspection.
  - Character-Level CNN / TensorFlow / PyTorch / XGBoost / LightGBM.
  - Celery/Redis background workers, PostgreSQL, Docker, cloud deployment.
- **Manual Verification Remaining (`docs/TEST_REPORT.md`)**:
  - 26 of 38 manual test cases remain unrecorded (Sections 2, 4, 5, 6, and remaining rows in Sections 1, 3, 7).
