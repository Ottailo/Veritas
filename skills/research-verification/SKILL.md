---
name: research-verification
description: Audit sample statistics (GRIM/GRIMMER), PRISMA completeness, and citation grounding with veritas.py.
---

# Research Verification Skill

## Workflow
1. Run `python veritas.py grim` / `grimmer` on reported means and sample sizes.
2. Run `python veritas.py verify-citations` and `verify-grounding` to catch ungrounded claims or `<think>` leaks.
3. Run `python veritas.py prisma-audit` on systematic review drafts.
