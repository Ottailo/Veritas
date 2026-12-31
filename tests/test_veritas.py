import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import veritas  # noqa: E402


class TestVeritas(unittest.TestCase):
    def test_grim_consistent_and_inconsistent(self) -> None:
        ok = veritas.grim_check("3.45", sample_size=47)
        self.assertTrue(ok["is_grim_consistent"])
        self.assertEqual(ok["possible_integer_sum"], 162)
        self.assertEqual(ok["verdict"], "CONSISTENT")

        bad = veritas.grim_check("3.42", sample_size=47)
        self.assertFalse(bad["is_grim_consistent"])
        self.assertEqual(bad["verdict"], "INCONSISTENT")

        multi_item = veritas.grim_check("3.42", sample_size=47, items=3)
        self.assertTrue(multi_item["is_grim_consistent"])

    def test_verify_citations_offline_and_file_extraction(self) -> None:
        res = veritas.verify_citations(
            urls=["https://example.com/paper", "not-a-url"],
            dois=["10.1038/s41586-020-2649-2", "bad-doi"],
            offline=True,
        )
        self.assertEqual(res["total"], 4)
        self.assertEqual(res["passed"], 2)
        self.assertEqual(res["failed"], 2)
        self.assertFalse(res["all_passed"])

        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "refs.md"
            md.write_text("See https://example.org/study and DOI 10.1145/3290605.3300233.", encoding="utf-8")
            extracted = veritas.verify_citations(file_path=str(md), offline=True)
            self.assertEqual(extracted["total"], 2)
            self.assertTrue(extracted["all_passed"])

    def test_verify_citations_online_mocked(self) -> None:
        with mock.patch("veritas._check_http", return_value=(True, 200, None)):
            res = veritas.verify_citations(
                urls=["https://example.com"],
                dois=["10.1038/s41586-020-2649-2"],
                offline=False,
            )
            self.assertTrue(res["all_passed"])
            self.assertEqual(res["passed"], 2)

    def test_dom_probe_extracts_metadata_links_and_json_ld(self) -> None:
        html = """<!doctype html>
        <html>
          <head>
            <title>Test Study</title>
            <meta name="description" content="Sample description">
            <link rel="canonical" href="/canonical-page">
            <script type="application/ld+json">{"@type": "ScholarlyArticle", "name": "Demo"}</script>
          </head>
          <body>
            <h1>Main Title</h1>
            <h2>Methods</h2>
            <a href="/data.csv" rel="nofollow">Download CSV</a>
          </body>
        </html>"""
        res = veritas.dom_probe(html_text=html, base_url="https://example.com/study/")
        self.assertEqual(res["title"], "Test Study")
        self.assertEqual(res["canonical"], "https://example.com/canonical-page")
        self.assertEqual(res["meta"]["description"], "Sample description")
        self.assertEqual(res["heading_count"], 2)
        self.assertEqual(res["links"][0]["href"], "https://example.com/data.csv")
        self.assertEqual(res["json_ld_count"], 1)
        self.assertEqual(res["json_ld"][0]["@type"], "ScholarlyArticle")

    def test_cli_grim_exit_codes(self) -> None:
        ok = subprocess.run(
            [sys.executable, str(ROOT / "veritas.py"), "grim", "--mean", "3.45", "--n", "47"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0)

        bad = subprocess.run(
            [sys.executable, str(ROOT / "veritas.py"), "grim", "--mean", "3.42", "--n", "47"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad.returncode, 1)

    def test_prisma_audit_passes_complete_and_fails_incomplete(self) -> None:
        complete_md = """
# Systematic Review

## Eligibility Criteria
- Inclusion criteria: RCTs published 2018-2025 in English.
- Exclusion criteria: Case reports and editorials.

## Search Strategy
Last searched 2025-02-01 (Date Range: 2018-2025).
Query: ("machine learning" OR "deep learning") AND ("trading" NOT "crypto")

## Study Selection
- Records identified (n = 420)
- Records screened (n = 350)
- Records excluded (n = 310)
- Studies included (n = 40)

## Risk of Bias Assessment
Assessed using RoB 2: 28 Low Risk, 10 Some Concerns, 2 High Risk.
"""
        ok = veritas.prisma_audit(markdown_text=complete_md)
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["passed_checks"], 5)
        self.assertEqual(ok["checks"]["screening_counts_flow"]["counts"]["included"], 40)

        incomplete_md = "# Review\n## Search Strategy\nWe searched papers.\n"
        bad = veritas.prisma_audit(markdown_text=incomplete_md)
        self.assertFalse(bad["passed"])
        self.assertIn("date_bounds", bad["missing"])
        self.assertIn("risk_of_bias_check", bad["missing"])

    def test_extract_schema_jsonld_og_tables_and_heading_hierarchy(self) -> None:
        html = """<!doctype html>
        <html>
          <head>
            <title>Benchmark Report</title>
            <meta property="og:title" content="OG Benchmark">
            <meta property="og:type" content="article">
            <meta name="twitter:card" content="summary_large_image">
            <link rel="canonical" href="/report">
            <script type="application/ld+json">{"@context":"https://schema.org","@type":"Dataset","name":"Bench"}</script>
          </head>
          <body>
            <h1>Overview</h1>
            <h2>Results</h2>
            <h3>Table Summary</h3>
            <table>
              <caption>Metrics</caption>
              <thead><tr><th>Model</th><th>Score</th></tr></thead>
              <tbody><tr><td>A</td><td>0.91</td></tr><tr><td>B</td><td>0.84</td></tr></tbody>
            </table>
          </body>
        </html>"""
        res = veritas.extract_schema(html_text=html, base_url="https://example.org/docs/")
        self.assertEqual(res["opengraph"]["title"], "OG Benchmark")
        self.assertEqual(res["twitter"]["card"], "summary_large_image")
        self.assertEqual(res["json_ld"][0]["@type"], "Dataset")
        self.assertEqual(res["table_count"], 1)
        self.assertEqual(res["tables"][0]["headers"], ["Model", "Score"])
        self.assertEqual(res["tables"][0]["row_count"], 2)
        self.assertEqual(res["heading_hierarchy"][0]["text"], "Overview")
        self.assertEqual(res["heading_hierarchy"][0]["children"][0]["children"][0]["text"], "Table Summary")

    def test_cli_prisma_audit_and_extract_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "review.md"
            md.write_text("# Review\n## Eligibility\nInclude: RCTs. Exclude: reviews.\n", encoding="utf-8")
            p_proc = subprocess.run(
                [sys.executable, str(ROOT / "veritas.py"), "prisma-audit", str(md)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_proc.returncode, 1)
            self.assertFalse(json.loads(p_proc.stdout)["passed"])

            html_file = Path(tmp) / "page.html"
            html_file.write_text("<html><head><title>Doc</title></head><body><h1>H1</h1><h2>H2</h2></body></html>", encoding="utf-8")
            s_proc = subprocess.run(
                [sys.executable, str(ROOT / "veritas.py"), "extract-schema", str(html_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(s_proc.returncode, 0)
            s_out = json.loads(s_proc.stdout)
            self.assertEqual(s_out["source_kind"], "file")
            self.assertEqual(s_out["heading_count"], 2)

    def test_grimmer_ssrf_grounding_and_soft_failure(self) -> None:
        # GRIMMER: N=10, mean=2.50 (sum=25 odd), sd=0.00 requires all equal (impossible for sum=25, N=10)
        bad_grimmer = veritas.grimmer_check(mean="2.50", sd="0.00", sample_size=10)
        self.assertFalse(bad_grimmer["is_grimmer_consistent"])
        good_grimmer = veritas.grimmer_check(mean="2.50", sd="0.53", sample_size=10)
        self.assertTrue(good_grimmer["is_grimmer_consistent"])

        # SSRF link-local block (assert_safe_url + dom_probe)
        with self.assertRaises(ValueError):
            veritas.assert_safe_url("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ValueError):
            veritas.dom_probe(url="http://169.254.169.254/latest/meta-data/")

        dp_sf = veritas.dom_probe(html_text="<html><head><title>Access Denied</title></head><body></body></html>")
        self.assertTrue(dp_sf["soft_failure"])

        # Grounding + <think> leak
        g_res = veritas.verify_grounding(
            "<think>secret</think> See [insight:abc1] and [source:fake99].",
            ["source_insight:abc1", "note:n1"],
        )
        self.assertFalse(g_res["passed"])
        self.assertTrue(g_res["has_think_leak"])
        self.assertEqual(g_res["ungrounded"], ["source:fake99"])

        # Soft failure sentinel
        sf = veritas.extract_schema(html_text="<html><head><title>Just a moment...</title></head><body></body></html>")
        self.assertTrue(sf["soft_failure"])

    def test_studio_installer_check_json(self) -> None:
        install_py = Path(__file__).resolve().parents[1] / "setup" / "install.py"
        proc = subprocess.run([sys.executable, str(install_py), "--check", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["studio"], "Veritas")
        self.assertIn("core", payload["profiles"])


if __name__ == "__main__":
    unittest.main()
