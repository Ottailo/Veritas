#!/usr/bin/env python3
"""Veritas: Statistical integrity (GRIM), citation/DOI verification, and structured DOM probe CLI."""

from __future__ import annotations

import argparse
import html.parser
import json
import math
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_DOI_RE = re.compile(r"^10\.\d{4,9}/[-._;()/:A-Za-z0-9]+$")
_DOI_EXTRACT_RE = re.compile(r"\b10\.\d{4,9}/[-._;()/:A-Za-z0-9]+\b")
_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")


def _infer_decimals(mean_str: str) -> int:
    if "." not in mean_str:
        return 0
    frac = mean_str.split(".", 1)[1]
    return len(frac)


def grim_check(
    mean: float | str,
    sample_size: int,
    decimals: int | None = None,
    items: int = 1,
) -> dict[str, Any]:
    """Run GRIM (Granularity-Related Inconsistency of Means) check."""
    if sample_size <= 0:
        raise ValueError(f"sample_size must be > 0, got {sample_size}")
    if items <= 0:
        raise ValueError(f"items must be > 0, got {items}")

    mean_str = str(mean).strip()
    reported_mean = float(mean_str)
    if not math.isfinite(reported_mean):
        raise ValueError(f"mean must be finite, got {mean}")

    dec = decimals if decimals is not None else _infer_decimals(mean_str)
    if dec < 0:
        raise ValueError(f"decimals must be >= 0, got {dec}")

    effective_n = sample_size * items
    raw_sum = reported_mean * effective_n
    candidates = sorted({math.floor(raw_sum), math.ceil(raw_sum)})
    half_ulp = 0.5 * (10.0 ** (-dec)) + 1e-12

    best_sum = candidates[0]
    best_recalc = candidates[0] / effective_n
    best_diff = abs(best_recalc - reported_mean)
    is_consistent = False

    for cand in candidates:
        recalc = cand / effective_n
        diff = abs(recalc - reported_mean)
        if diff < best_diff:
            best_diff = diff
            best_sum = cand
            best_recalc = recalc
        if diff <= half_ulp or round(recalc, dec) == round(reported_mean, dec):
            is_consistent = True
            best_sum = cand
            best_recalc = recalc
            best_diff = diff
            break

    return {
        "reported_mean": reported_mean,
        "sample_size": sample_size,
        "items": items,
        "decimals": dec,
        "possible_integer_sum": best_sum,
        "recalculated_mean": round(best_recalc, max(dec + 2, 4)),
        "discrepancy": round(best_recalc - reported_mean, max(dec + 2, 4)),
        "is_grim_consistent": is_consistent,
        "verdict": "CONSISTENT" if is_consistent else "INCONSISTENT",
    }


def is_valid_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url.strip())
    return parsed.scheme in ("http", "https") and bool(parsed.netloc) and "." in parsed.netloc


def is_valid_doi(doi: str) -> bool:
    cleaned = doi.strip().removeprefix("https://doi.org/").removeprefix("http://doi.org/").rstrip(".,;)")
    return bool(_DOI_RE.match(cleaned))


def _check_http(url: str, timeout: float = 8.0) -> tuple[bool, int | None, str | None]:
    headers = {"User-Agent": "VeritasAuditor/1.0"}
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = getattr(resp, "status", 200)
                return (200 <= code < 400), code, None
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (403, 405, 501):
                continue
            return False, exc.code, str(exc)
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            return False, None, str(exc)
    return False, None, "Unreachable"


def verify_citations(
    urls: list[str] | None = None,
    dois: list[str] | None = None,
    file_path: str | None = None,
    offline: bool = False,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Verify URL and DOI syntax and optional live reachability."""
    url_list = list(urls or [])
    doi_list = list(dois or [])

    if file_path:
        text = Path(file_path).read_text(encoding="utf-8-sig")
        for match in _URL_EXTRACT_RE.findall(text):
            cleaned = match.rstrip(".,;)")
            if cleaned not in url_list:
                url_list.append(cleaned)
        for match in _DOI_EXTRACT_RE.findall(text):
            cleaned = match.rstrip(".,;)")
            if cleaned not in doi_list:
                doi_list.append(cleaned)

    results: list[dict[str, Any]] = []
    for raw_url in url_list:
        valid_fmt = is_valid_url(raw_url)
        if not valid_fmt:
            results.append(
                {
                    "target": raw_url,
                    "kind": "url",
                    "valid_format": False,
                    "reachable": False,
                    "status_code": None,
                    "passed": False,
                    "error": "Invalid HTTP/HTTPS URL format",
                }
            )
            continue
        if offline:
            results.append(
                {
                    "target": raw_url,
                    "kind": "url",
                    "valid_format": True,
                    "reachable": None,
                    "status_code": None,
                    "passed": True,
                    "error": None,
                }
            )
        else:
            ok, code, err = _check_http(raw_url, timeout=timeout)
            results.append(
                {
                    "target": raw_url,
                    "kind": "url",
                    "valid_format": True,
                    "reachable": ok,
                    "status_code": code,
                    "passed": ok,
                    "error": err,
                }
            )

    for raw_doi in doi_list:
        cleaned = raw_doi.strip().removeprefix("https://doi.org/").removeprefix("http://doi.org/").rstrip(".,;)")
        valid_fmt = is_valid_doi(cleaned)
        if not valid_fmt:
            results.append(
                {
                    "target": raw_doi,
                    "kind": "doi",
                    "valid_format": False,
                    "reachable": False,
                    "status_code": None,
                    "passed": False,
                    "error": "Invalid DOI format",
                }
            )
            continue
        if offline:
            results.append(
                {
                    "target": cleaned,
                    "kind": "doi",
                    "valid_format": True,
                    "reachable": None,
                    "status_code": None,
                    "passed": True,
                    "error": None,
                }
            )
        else:
            api_url = f"https://doi.org/api/handles/{urllib.parse.quote(cleaned, safe='/')}"
            ok, code, err = _check_http(api_url, timeout=timeout)
            results.append(
                {
                    "target": cleaned,
                    "kind": "doi",
                    "valid_format": True,
                    "reachable": ok,
                    "status_code": code,
                    "passed": ok,
                    "error": err,
                }
            )

    passed_count = sum(1 for r in results if r["passed"])
    failed_count = len(results) - passed_count
    return {
        "offline": offline,
        "total": len(results),
        "passed": passed_count,
        "failed": failed_count,
        "all_passed": failed_count == 0 and len(results) > 0,
        "results": results,
    }


class _DOMExtractor(html.parser.HTMLParser):
    def __init__(self, base_url: str | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title: str = ""
        self.canonical: str | None = None
        self.meta: dict[str, str] = {}
        self.headings: list[dict[str, str]] = []
        self.links: list[dict[str, Any]] = []
        self.json_ld: list[Any] = []
        self._in_title = False
        self._in_heading: str | None = None
        self._in_link: dict[str, Any] | None = None
        self._in_json_ld = False
        self._skip_text = False
        self._buf: list[str] = []
        self._text_chars = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style"):
            if tag == "script" and attr_map.get("type", "").lower() == "application/ld+json":
                self._in_json_ld = True
                self._buf = []
            self._skip_text = True
            return
        if tag == "title":
            self._in_title = True
            self._buf = []
        elif tag == "meta":
            key = (attr_map.get("name") or attr_map.get("property") or "").strip().lower()
            content = attr_map.get("content", "").strip()
            if key and content:
                self.meta[key] = content
        elif tag == "link":
            rel = attr_map.get("rel", "").lower().split()
            href = attr_map.get("href", "").strip()
            if "canonical" in rel and href:
                self.canonical = urllib.parse.urljoin(self.base_url, href) if self.base_url else href
        elif tag in ("h1", "h2", "h3"):
            self._in_heading = tag
            self._buf = []
        elif tag == "a":
            href = attr_map.get("href", "").strip()
            resolved = urllib.parse.urljoin(self.base_url, href) if (self.base_url and href) else href
            self._in_link = {"href": resolved, "rel": attr_map.get("rel", ""), "text": ""}
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style"):
            if tag == "script" and self._in_json_ld:
                raw = "".join(self._buf).strip()
                if raw:
                    try:
                        self.json_ld.append(json.loads(raw))
                    except json.JSONDecodeError:
                        self.json_ld.append({"raw_error": "Invalid JSON-LD"})
                self._in_json_ld = False
                self._buf = []
            self._skip_text = False
            return
        if tag == "title" and self._in_title:
            self.title = " ".join("".join(self._buf).split())
            self._in_title = False
            self._buf = []
        elif tag == self._in_heading:
            text = " ".join("".join(self._buf).split())
            if text:
                self.headings.append({"tag": tag, "text": text})
            self._in_heading = None
            self._buf = []
        elif tag == "a" and self._in_link is not None:
            self._in_link["text"] = " ".join("".join(self._buf).split())
            if self._in_link["href"]:
                self.links.append(self._in_link)
            self._in_link = None
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_json_ld or self._in_title or self._in_heading or self._in_link is not None:
            self._buf.append(data)
        if not self._skip_text:
            self._text_chars += len(data.strip())


def dom_probe(
    html_text: str | None = None,
    file_path: str | None = None,
    url: str | None = None,
    base_url: str | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Extract structured metadata, headings, links, and JSON-LD from HTML."""
    resolved_base = base_url or url
    if html_text is None:
        if file_path:
            html_text = Path(file_path).read_text(encoding="utf-8-sig")
        elif url:
            req = urllib.request.Request(url, headers={"User-Agent": "VeritasDOMProbe/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                html_text = resp.read().decode("utf-8", errors="replace")
        else:
            raise ValueError("Provide --file or --url")

    parser = _DOMExtractor(base_url=resolved_base)
    parser.feed(html_text)
    parser.close()

    return {
        "title": parser.title,
        "canonical": parser.canonical,
        "meta": parser.meta,
        "heading_count": len(parser.headings),
        "headings": parser.headings,
        "link_count": len(parser.links),
        "links": parser.links,
        "json_ld_count": len(parser.json_ld),
        "json_ld": parser.json_ld,
        "text_chars": parser._text_chars,
    }


class _SchemaExtractor(html.parser.HTMLParser):
    """Lightweight stdlib HTML extractor for JSON-LD, OpenGraph, tables, and heading hierarchy."""

    def __init__(self, base_url: str | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title: str = ""
        self.canonical: str | None = None
        self.opengraph: dict[str, str] = {}
        self.twitter: dict[str, str] = {}
        self.meta: dict[str, str] = {}
        self.json_ld: list[Any] = []
        self.headings: list[dict[str, Any]] = []
        self.tables: list[dict[str, Any]] = []
        self.links: list[dict[str, str]] = []

        self._in_title = False
        self._in_json_ld = False
        self._in_heading: int | None = None
        self._in_link: dict[str, str] | None = None
        self._buf: list[str] = []

        self._cur_table: dict[str, Any] | None = None
        self._in_caption = False
        self._in_thead = False
        self._cur_row: list[str] | None = None
        self._cur_row_has_th = False
        self._in_cell: str | None = None
        self._cell_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag == "script" and attr_map.get("type", "").lower() == "application/ld+json":
            self._in_json_ld = True
            self._buf = []
        elif tag == "title":
            self._in_title = True
            self._buf = []
        elif tag == "meta":
            prop = attr_map.get("property", "").strip().lower()
            name = attr_map.get("name", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if content:
                if prop.startswith("og:"):
                    self.opengraph[prop[3:]] = content
                elif name.startswith("twitter:") or prop.startswith("twitter:"):
                    key = (name or prop).split(":", 1)[1]
                    self.twitter[key] = content
                elif name or prop:
                    self.meta[name or prop] = content
        elif tag == "link":
            rel = attr_map.get("rel", "").lower().split()
            href = attr_map.get("href", "").strip()
            if "canonical" in rel and href:
                self.canonical = urllib.parse.urljoin(self.base_url, href) if self.base_url else href
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._in_heading = int(tag[1])
            self._buf = []
        elif tag == "a":
            href = attr_map.get("href", "").strip()
            resolved = urllib.parse.urljoin(self.base_url, href) if (self.base_url and href) else href
            self._in_link = {"href": resolved, "rel": attr_map.get("rel", ""), "text": ""}
            self._buf = []
        elif tag == "table":
            self._cur_table = {"caption": "", "headers": [], "rows": []}
        elif self._cur_table is not None:
            if tag == "caption":
                self._in_caption = True
                self._cell_buf = []
            elif tag == "thead":
                self._in_thead = True
            elif tag == "tr":
                self._cur_row = []
                self._cur_row_has_th = False
            elif tag in ("th", "td") and self._cur_row is not None:
                self._in_cell = tag
                if tag == "th":
                    self._cur_row_has_th = True
                self._cell_buf = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script" and self._in_json_ld:
            raw = "".join(self._buf).strip()
            if raw:
                try:
                    self.json_ld.append(json.loads(raw))
                except json.JSONDecodeError:
                    self.json_ld.append({"raw_error": "Invalid JSON-LD"})
            self._in_json_ld = False
            self._buf = []
        elif tag == "title" and self._in_title:
            self.title = " ".join("".join(self._buf).split())
            self._in_title = False
            self._buf = []
        elif self._in_heading is not None and tag == f"h{self._in_heading}":
            text = " ".join("".join(self._buf).split())
            if text:
                self.headings.append({"level": self._in_heading, "tag": tag, "text": text})
            self._in_heading = None
            self._buf = []
        elif tag == "a" and self._in_link is not None:
            self._in_link["text"] = " ".join("".join(self._buf).split())
            if self._in_link["href"]:
                self.links.append(self._in_link)
            self._in_link = None
            self._buf = []
        elif self._cur_table is not None:
            if tag == "caption" and self._in_caption:
                self._cur_table["caption"] = " ".join("".join(self._cell_buf).split())
                self._in_caption = False
                self._cell_buf = []
            elif tag == "thead":
                self._in_thead = False
            elif tag == self._in_cell and self._cur_row is not None:
                self._cur_row.append(" ".join("".join(self._cell_buf).split()))
                self._in_cell = None
                self._cell_buf = []
            elif tag == "tr" and self._cur_row is not None:
                if any(cell for cell in self._cur_row):
                    is_header = self._in_thead or (
                        not self._cur_table["headers"] and not self._cur_table["rows"] and self._cur_row_has_th
                    )
                    if is_header and not self._cur_table["headers"]:
                        self._cur_table["headers"] = self._cur_row
                    else:
                        self._cur_table["rows"].append(self._cur_row)
                self._cur_row = None
            elif tag == "table":
                self._cur_table["row_count"] = len(self._cur_table["rows"])
                self.tables.append(self._cur_table)
                self._cur_table = None

    def handle_data(self, data: str) -> None:
        if self._in_json_ld or self._in_title or self._in_heading is not None or self._in_link is not None:
            self._buf.append(data)
        if self._in_caption or self._in_cell is not None:
            self._cell_buf.append(data)


def _build_heading_tree(headings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert flat heading list into a nested heading hierarchy."""
    roots: list[dict[str, Any]] = []
    stack: list[dict[str, Any]] = []
    for item in headings:
        node = {"level": item["level"], "tag": item["tag"], "text": item["text"], "children": []}
        while stack and stack[-1]["level"] >= node["level"]:
            stack.pop()
        if stack:
            stack[-1]["children"].append(node)
        else:
            roots.append(node)
        stack.append(node)
    return roots


def extract_schema(
    target: str | None = None,
    html_text: str | None = None,
    base_url: str | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Extract JSON-LD, OpenGraph, tables, and heading hierarchy from HTML or URL."""
    resolved_base = base_url
    source_kind = "inline"
    if html_text is None:
        if not target:
            raise ValueError("Provide an HTML file path or HTTP/HTTPS URL")
        if is_valid_url(target):
            source_kind = "url"
            resolved_base = resolved_base or target
            req = urllib.request.Request(target, headers={"User-Agent": "VeritasSchemaExtractor/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                html_text = resp.read().decode("utf-8", errors="replace")
        else:
            source_kind = "file"
            html_text = Path(target).read_text(encoding="utf-8-sig")

    parser = _SchemaExtractor(base_url=resolved_base)
    parser.feed(html_text)
    parser.close()

    return {
        "source_kind": source_kind,
        "title": parser.title,
        "canonical": parser.canonical,
        "description": parser.opengraph.get("description") or parser.meta.get("description"),
        "json_ld_count": len(parser.json_ld),
        "json_ld": parser.json_ld,
        "opengraph": parser.opengraph,
        "twitter": parser.twitter,
        "meta": parser.meta,
        "table_count": len(parser.tables),
        "tables": parser.tables,
        "heading_count": len(parser.headings),
        "headings": parser.headings,
        "heading_hierarchy": _build_heading_tree(parser.headings),
        "link_count": len(parser.links),
        "links": parser.links,
    }


def _extract_prisma_count(text: str, patterns: list[str]) -> int | None:
    for pat in patterns:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            return int(m.group(1).replace(",", ""))
    return None


def prisma_audit(md_path: str | None = None, markdown_text: str | None = None) -> dict[str, Any]:
    """Audit a systematic review Markdown document against PRISMA 2020 completeness gates."""
    if markdown_text is None:
        if not md_path:
            raise ValueError("Provide path to systematic review Markdown file")
        markdown_text = Path(md_path).read_text(encoding="utf-8-sig")

    # 1. Search string / boolean strategy
    has_boolean = bool(re.search(r"\b(AND|OR|NOT)\b", markdown_text))
    has_search_sec = bool(re.search(r"(?im)^#{1,4}\s+.*search\s+(strategy|string|query)", markdown_text))
    search_passed = has_search_sec and has_boolean

    # 2. Date bounds
    has_date_range = bool(
        re.search(r"\b(19\d{2}|20\d{2})\s*(?:[-–—]|to|through)\s*(19\d{2}|20\d{2}|present)\b", markdown_text, re.I)
        or re.search(r"(?im)(date\s+range|last\s+searched|published\s+(between|from|after|before))", markdown_text)
    )

    # 3. Inclusion / exclusion criteria
    has_inclusion = bool(re.search(r"(?i)\b(inclusion|include|eligible)\b", markdown_text))
    has_exclusion = bool(re.search(r"(?i)\b(exclusion|exclude|ineligible)\b", markdown_text))
    criteria_passed = has_inclusion and has_exclusion

    # 4. Screening counts flow + consistency check
    identified = _extract_prisma_count(
        markdown_text,
        [r"records?\s+identified[^0-9\n]{0,30}(?:n\s*=\s*)?(\d[\d,]*)", r"identified\s*\(\s*n\s*=\s*(\d[\d,]*)\s*\)"],
    )
    screened = _extract_prisma_count(
        markdown_text,
        [r"records?\s+screened[^0-9\n]{0,30}(?:n\s*=\s*)?(\d[\d,]*)", r"screened\s*\(\s*n\s*=\s*(\d[\d,]*)\s*\)"],
    )
    excluded = _extract_prisma_count(
        markdown_text,
        [r"(?:records?|reports?|studies)\s+excluded[^0-9\n]{0,30}(?:n\s*=\s*)?(\d[\d,]*)", r"excluded\s*\(\s*n\s*=\s*(\d[\d,]*)\s*\)"],
    )
    included = _extract_prisma_count(
        markdown_text,
        [r"studies\s+included[^0-9\n]{0,30}(?:n\s*=\s*)?(\d[\d,]*)", r"included\s*\(\s*n\s*=\s*(\d[\d,]*)\s*\)"],
    )
    extracted_counts = {
        "identified": identified,
        "screened": screened,
        "excluded": excluded,
        "included": included,
    }
    present_counts = sum(1 for v in extracted_counts.values() if v is not None)
    flow_consistent = True
    if identified is not None and screened is not None and screened > identified:
        flow_consistent = False
    if screened is not None and included is not None and included > screened:
        flow_consistent = False
    if identified is not None and included is not None and included > identified:
        flow_consistent = False
    screening_passed = present_counts >= 3 and flow_consistent

    # 5. Risk of bias check
    has_rob = bool(
        re.search(
            r"(?i)\b(risk\s+of\s+bias|rob\s*2|robins-i|quadas-2|newcastle-ottawa|low\s+risk|some\s+concerns|high\s+risk)\b",
            markdown_text,
        )
    )

    checks = {
        "search_string": {
            "passed": search_passed,
            "has_search_section": has_search_sec,
            "has_boolean_operators": has_boolean,
        },
        "date_bounds": {"passed": has_date_range},
        "inclusion_exclusion_criteria": {
            "passed": criteria_passed,
            "has_inclusion": has_inclusion,
            "has_exclusion": has_exclusion,
        },
        "screening_counts_flow": {
            "passed": screening_passed,
            "counts": extracted_counts,
            "flow_consistent": flow_consistent,
        },
        "risk_of_bias_check": {"passed": has_rob},
    }
    missing = [name for name, detail in checks.items() if not detail["passed"]]
    passed_count = len(checks) - len(missing)

    return {
        "file": md_path,
        "passed": len(missing) == 0,
        "score": round(passed_count / len(checks), 4),
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "missing": missing,
        "checks": checks,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="veritas", description="Veritas statistical & citation verification CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_grim = sub.add_parser("grim", help="GRIM statistical mean-granularity consistency test")
    p_grim.add_argument("--mean", default=None, help="Reported mean (e.g. 3.45)")
    p_grim.add_argument("--n", type=int, default=None, help="Sample size N")
    p_grim.add_argument("--decimals", type=int, default=None, help="Reported decimal places (auto-inferred if omitted)")
    p_grim.add_argument("--items", type=int, default=1, help="Number of integer Likert items averaged (default: 1)")
    p_grim.add_argument("--batch", default=None, help="Path to JSON array of {mean, n, decimals?, items?}")

    p_cite = sub.add_parser("verify-citations", help="Verify URL/DOI syntax and live reachability")
    p_cite.add_argument("--urls", nargs="*", default=[], help="URLs to verify")
    p_cite.add_argument("--dois", nargs="*", default=[], help="DOIs to verify")
    p_cite.add_argument("--file", default=None, help="Extract URLs/DOIs from markdown/text file")
    p_cite.add_argument("--offline", action="store_true", help="Validate syntax only without network requests")
    p_cite.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")

    p_dom = sub.add_parser("dom-probe", help="Extract structured metadata, headings, links, and JSON-LD from HTML")
    p_dom.add_argument("--file", default=None, help="Local HTML file path")
    p_dom.add_argument("--url", default=None, help="Remote HTML URL")
    p_dom.add_argument("--base-url", default=None, help="Base URL for resolving relative links")
    p_dom.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")

    p_prisma = sub.add_parser("prisma-audit", help="PRISMA 2020 systematic-review completeness gate")
    p_prisma.add_argument("md", help="Path to systematic review Markdown file")

    p_schema = sub.add_parser("extract-schema", help="Extract JSON-LD, OpenGraph, tables, and heading hierarchy")
    p_schema.add_argument("html_or_url", help="Local HTML file path or HTTP/HTTPS URL")
    p_schema.add_argument("--base-url", default=None, help="Base URL for resolving relative links")
    p_schema.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "grim":
            if args.batch:
                items_in = json.loads(Path(args.batch).read_text(encoding="utf-8-sig"))
                results = [
                    grim_check(
                        mean=entry["mean"],
                        sample_size=int(entry["n"]),
                        decimals=entry.get("decimals"),
                        items=int(entry.get("items", 1)),
                    )
                    for entry in items_in
                ]
                all_ok = all(r["is_grim_consistent"] for r in results)
                print(json.dumps({"all_consistent": all_ok, "results": results}, indent=2))
                return 0 if all_ok else 1
            if args.mean is None or args.n is None:
                raise ValueError("Provide --mean and --n (or --batch PATH)")
            res = grim_check(mean=args.mean, sample_size=args.n, decimals=args.decimals, items=args.items)
            print(json.dumps(res, indent=2))
            return 0 if res["is_grim_consistent"] else 1

        if args.command == "verify-citations":
            res = verify_citations(
                urls=args.urls,
                dois=args.dois,
                file_path=args.file,
                offline=args.offline,
                timeout=args.timeout,
            )
            print(json.dumps(res, indent=2))
            return 0 if res["all_passed"] else 1

        if args.command == "dom-probe":
            res = dom_probe(
                file_path=args.file,
                url=args.url,
                base_url=args.base_url,
                timeout=args.timeout,
            )
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "prisma-audit":
            res = prisma_audit(md_path=args.md)
            print(json.dumps(res, indent=2))
            return 0 if res["passed"] else 1

        if args.command == "extract-schema":
            res = extract_schema(
                target=args.html_or_url,
                base_url=args.base_url,
                timeout=args.timeout,
            )
            print(json.dumps(res, indent=2))
            return 0
    except (ValueError, json.JSONDecodeError, OSError, urllib.error.URLError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
