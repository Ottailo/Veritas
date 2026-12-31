<p align="center">
  <img src="assets/banner.svg" alt="Veritas Research Studio Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.0.0-6366f1?style=flat-square" alt="Version 2.0.0" />
  <img src="https://img.shields.io/badge/tier-audit--studio-818cf8?style=flat-square" alt="Audit Studio" />
  <img src="https://img.shields.io/badge/license-MIT-10b981?style=flat-square" alt="MIT License" />
</p>

# Veritas

**Never cite a broken URL, an impossible sample mean, or a hallucinated paper.**

When an agent writes a research brief or scrapes web docs, silent errors creep in fast — impossible decimals for a given sample size `N`, ungrounded citations, `<think>` tag leaks, or Cloudflare challenge pages treated as real content. **Veritas** catches all of them deterministically.

## Quickstart

```bash
git clone https://github.com/Ottailo/Veritas.git
cd Veritas
python setup/install.py --check
python setup/install.py core
```

## Deterministic Gates (`veritas.py`)

* `grim` / `grimmer`: Tests whether reported integer-scale sample means and percentages are mathematically possible for sample size `N`.
* `verify-citations` / `verify-grounding`: Checks live URL/DOI resolution, typed citation grounding, and `<think>` tag leaks.
* `dom-probe` / `extract-schema`: Extracts structured HTML metadata with private/IMDS SSRF blocks and soft-failure bot-wall detection.
* `prisma-audit`: Audits systematic literature review completeness.

## Works Anywhere

Runs on stdlib Python — clone into `~/Downloads/Veritas` or any research workspace and run immediately.

## Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```
