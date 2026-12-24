---
trigger: model_decision
description: Use when creating or editing Django templates, CSS, JavaScript, or anything the user sees on screen.
---

# UI rules (full spec: `docs/06_UI_GUIDELINES.md`; visual reference: `design_reference/`)

- Django templates extending `templates/base.html`. One stylesheet, one script, self-hosted fonts.
- No inline styles, frameworks, CDN, icon library or emoji. Dark theme on screen; PDF/print stays light.
- Use the CSS variables in `docs/06`. Green is an accent only and never marks a result. Red only for must-read items (max 3).
- The user sees a verdict and findings. Never a score, points table or High/Medium/Low.
- Show the submitted URL only as defanged plain text. Never a link or button, no `urlize`, no `|safe` on user data.
- Unavailable checks are never shown as "no match". Never write "Safe". Every verdict has a text label and symbol.
