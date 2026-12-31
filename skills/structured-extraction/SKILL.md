---
name: structured-extraction
description: Probe DOM schemas and extract structured HTML metadata with SSRF guards and soft-failure detection via veritas.py.
---

# Structured Extraction Skill

## Workflow
1. Run `python veritas.py dom-probe <url_or_html>` and `extract-schema` to inspect structured headings, links, and JSON-LD.
2. Reject private/IMDS URLs and flag soft-failure challenge pages automatically.
