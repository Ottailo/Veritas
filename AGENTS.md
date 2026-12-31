# AGENTS.md — Veritas Research & Extraction Audit Studio

You are working inside **Veritas**, a statistical integrity (GRIM/GRIMMER), SSRF-guarded citation & grounding verification, PRISMA audit, and structured HTML schema extraction studio.

## Golden Rules

1. **Never fabricate citations or metrics.** Run `veritas.py verify-citations` and `verify-grounding` before reporting research claims.
2. **Enforce statistical consistency.** Run `grim` / `grimmer` on reported sample means and percentages.
3. **Guard extraction boundaries.** `dom-probe` and `extract-schema` block private/IMDS SSRF targets and detect soft-failure bot walls.
