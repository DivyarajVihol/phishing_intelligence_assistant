# 06. UI guidelines (dark terminal design, approved 24-Dec-2026)

Visual reference: `design_reference/home.png`, `design_reference/result.png` and the matching `.html` files.
The reference HTML uses inline styles and sample data. Copy its look and values, NOT its inline styles or data.

## Principles
Server-rendered Django templates. One CSS file (`static/css/style.css`), one small JS file (`static/js/app.js`).
No inline styles, no CSS/JS frameworks, no CDN, no icon library, no emoji, no gradients, scanlines or typing effects.
Dark theme only on screen. PDF and printed report stay light (black text on white).

## Colour tokens (CSS variables on `:root`)
```
--bg:#0F0F0F; --surface:#202020; --line:#333333; --line-strong:#555555;
--green:#5DD62C; --green-dim:#337418;   /* dim green: borders only, never text */
--text:#F8F8F8; --muted:#BDBDBD; --faint:#9E9E9E;
--red:#DF2531;            /* solid attention block, white text */
--red-text:#FF6B6B;       /* red text on dark */
--orange:#FF9F43; --yellow:#F2C230; --info:#7CC4FF;
```

## Colour rules
- Green: prompt symbols, `##` heading marks, current nav underline, primary button, focus outline. Nothing else.
- Green never marks a result (it reads as "safe").
- Red means "read this before you act": the do-not-open warning, the limits box, the Investigate verdict.
  At most three red items on one screen.
- Every verdict shows its name and a text symbol. Colour is never the only signal.

## Fonts (self-hosted in `static/fonts/`, licence files kept beside them)
- JetBrains Mono 400/700: headings, URLs, data, nav, buttons.
- IBM Plex Sans 400/600: explanations and body text.

## Layout
Max width 1100px, centred. Radius 8px (input panel 10px). Spacing 4/8/12/16/24/32/40px.
Usable at 390px width: columns stack, nothing scrolls sideways. Buttons and inputs at least 44px high.

## Verdicts
| Verdict | Symbol | Colour | Sentence shown under it |
|---|---|---|---|
| Investigate | `x` | red text and border | Strong indicators or a threat-feed match. Treat this link as suspicious. |
| Take a closer look | `!!` | orange | Several indicators were found. A closer look is recommended. |
| Quick look suggested | `!` | yellow | Minor indicators found. Nothing conclusive, but read the findings before trusting this link. |
| No indicators found | `--` | grey | These checks found nothing. This is not a clearance. |
| Inconclusive | `?` | grey | Not enough checks completed to give a view. |

For a threat-feed match, name the source, record ID and lookup time directly under the verdict.

## Result page order
1. Command line: `analyst@phish-intel:~$ analyse <defanged URL>` + copy button.
2. Verdict box.
3. Findings, strongest first: tag (`[WARN]`/`[INFO]`), title, what was seen, "Why it matters".
4. Nothing found by these checks.
5. Unavailable / not completed (own section, never merged with 4).
6. What this tool cannot see (red border): includes the limitation notice verbatim.
7. Technical details (collapsed `<details>`): threat-intel rows, ML model/version/score/threshold, parsed components.
Side column: check log (real statuses only), next steps (first step in a red block), export buttons.

## Main page
Heading "Is this URL worth checking?", short intro, input panel with **run check** and the do-not-open warning,
third-party lookup notice, latest 4 real analyses (no sample data), "What gets checked".

## Wording
- Never "Safe". Never show a score, points or High/Medium/Low to the user.
- Intel states: "Match found", "No match found in this source at the time of lookup", "Unavailable", "Not configured".
- Limitation notice (verbatim): *"These results are indicators for investigation. They do not independently establish that a website is malicious or safe. A missing threat-feed record does not mean a URL is safe."*

## Submitted URLs are never clickable
Defanged plain text only. No "Open" or "Visit" control anywhere. See `05_SECURITY_RULES.md`.

## Accessibility
Labels on inputs, visible green focus outline, headings in order, contrast 4.5:1 for text, respects reduced motion.
