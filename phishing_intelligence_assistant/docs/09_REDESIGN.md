# 09. Redesign phases (verdict + dark terminal UI)

Run the prompts one at a time. Review and commit after each.

## Verdict rules (used by Prompt 2)
Computed in plain Python from the internal assessment and findings; first match wins:
1. internal level `high` -> Investigate
2. internal level `inconclusive` -> Inconclusive
3. internal level `medium` -> Take a closer look
4. internal level `low_observed` and (any flagged finding has severity `high`, OR flagged findings of severity `medium` or `high` come from two or more different groups; an ML phishing-like result counts as a flagged `medium` finding in group `ml`) -> Take a closer look
5. internal level `low_observed` and any finding `flagged` with severity low, medium or high -> Quick look suggested
6. any check `unavailable` -> Inconclusive
7. otherwise -> No indicators found
`info` findings never raise a verdict. No change to weights, bands or thresholds.

## Prompt 1: docs, design system, main page (plan Day 1)
```
Follow AGENTS.md and read docs/06_UI_GUIDELINES.md, docs/09_REDESIGN.md and design_reference/
(home.png, result.png, home.html, result.html, fonts/).
AGENTS.md, docs/06, docs/09 and .agents/rules/ui-style.md were just replaced. First compare them with
git diff and tell me if a project-specific rule was lost; do not guess it back.
Then make these small doc edits only:
- docs/01_PROJECT_SPEC.md: replace the "Risk level and risk score" section: the user sees a verdict and
  findings; level and score are internal (keep the rules about them).
- docs/03_ARCHITECTURE.md: note that verdict is derived in risk_engine/verdict.py (rules in docs/09).
- docs/08_BUILD_PLAN.md: add one line pointing to docs/09 for the redesign phases.
Then build ONLY the design foundation and main page:
1. Copy design_reference/fonts/ (fonts and licence files) to static/fonts/.
2. Rewrite static/css/style.css with the tokens and rules in docs/06. If it would exceed 200 lines,
   stop and ask me how to split it.
3. Restyle templates/base.html (header ">_ phish-intel", nav analyse/history/dashboard, current page
   underlined) and templates/analysis/submit.html to match home.png. Recent checks show the latest 4
   real analyses (defanged URL and date, no verdict yet), with an empty state.
4. Make result, history, dashboard and report templates readable in the new theme without changing
   their content. Remove the inline style in result.html (use a <progress> element or remove the bar).
Do not copy inline styles or sample data from the reference HTML. No behaviour changes, no new packages.
Tests: main page 200, no-open checks still pass, no "style=" in templates. Run python manage.py test apps ml.
Report files changed, test count and anything not done. Then STOP.
```

## Prompt 2: verdict, result page, exports (plan Day 2)
```
Follow AGENTS.md, docs/06 and docs/09. Look at design_reference/result.png and result.html.
1. Add apps/risk_engine/verdict.py with a pure function implementing "Verdict rules" in docs/09.
   Derive it from stored data so old history records work; no migration unless you ask me first.
2. Rebuild templates/analysis/result.html in the docs/06 section order. No score, points table or
   High/Medium/Low. Put "Why it matters" texts per check in one plain Python module with a generic
   fallback, and list every text in your report so I can review the wording.
   The check log shows real statuses only (done / unavailable / skipped), no fake animation.
3. Add verdict tags to the recent checks on the main page.
4. HTML report and PDF: same verdict, findings and limits, light theme, no score, no hyperlinks.
5. JSON: add "verdict"; keep "score" and level fields unchanged for compatibility.
6. Tests: each verdict rule, parivaahan-like case (only a low DNS finding) gives Quick look suggested,
   no score text on result page, report or PDF, no-open checks for every verdict.
7. Update README (verdict explained, score is internal, fonts and licences).
Do not change weights, thresholds or detection checks. Run python manage.py test apps ml.
Report files changed, test count and anything not done. Then STOP.
```

## Later (plan Day 3)
History and dashboard get verdict tags, filter and counts. Until then they still show the old score.
