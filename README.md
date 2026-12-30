# Veritas

Statistical integrity, citation verification, PRISMA audit, and structured HTML extraction CLI.

## What It Does

* `grim`: Runs Granularity-Related Inconsistency of Means (GRIM) checks against reported means and sample sizes.
* `verify-citations`: Validates DOI/URL formatting and checks live HTTP reachability for cited sources.
* `prisma-audit`: Checks systematic review markdown for search strings, date bounds, inclusion/exclusion criteria, screening count math, and risk-of-bias fields.
* `dom-probe` / `extract-schema`: Extracts structured JSON-LD, OpenGraph metadata, tables, and heading hierarchies from HTML or live URLs.

## Usage

```bash
python veritas.py grim --mean 3.45 --n 12 --items 1
python veritas.py verify-citations --file ./references.md
python veritas.py prisma-audit --file ./review.md
python veritas.py extract-schema --file ./page.html
```

## Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```
