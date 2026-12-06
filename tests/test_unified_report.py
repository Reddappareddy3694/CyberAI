import unittest
import json
from pathlib import Path
import subprocess
import sys

from agent.report_generator import (
    EVIDENCE_FILE,
    PACO_HEADER_REPORT_FILE,
    REPORT_FILE,
    VERIFICATION_STATUSES,
    build_unified_report,
    load_paco_header_report,
    unified_findings,
)
from agent.header_analyzer import build_report as build_header_report


class UnifiedReportTests(unittest.TestCase):
    def setUp(self):
        self.paco_evidence = {
            "url": "https://paco.example/login?token=URL_SECRET",
            "status_code": 200,
            "headers": {
                "Content-Security-Policy": "default-src 'self'",
                "Set-Cookie": "cookie=COOKIE_VALUE_SECRET",
                "Authorization": "PASSWORD_SECRET",
                "X-Session-Token": "SESSION_SECRET",
                "Date": "Sat, 05 Dec 2026 10:24:13 GMT",
            },
            "cookie_values": "COOKIE_VALUE_SECRET",
            "cookies": [
                {
                    "name": "session_cookie",
                    "secure": True,
                    "httponly": True,
                    "samesite": "Lax",
                    "path": "/",
                    "value": "COOKIE_VALUE_SECRET",
                }
            ],
        }
        self.synthetic_auth = {
            "synthetic": True,
            "controls": {"mfa_available": True},
            "password": "PASSWORD_SECRET",
            "session_token": "SESSION_SECRET",
        }
        self.header_report = build_header_report(self.paco_evidence)

    def test_module_and_script_execution_modes(self):
        root = Path(__file__).resolve().parent.parent
        for arguments in (
            ["-m", "agent.report_generator"],
            ["agent/report_generator.py"],
        ):
            result = subprocess.run(
                [sys.executable, *arguments], cwd=root, capture_output=True,
                text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("REPORT GENERATION COMPLETE", result.stdout)

    def test_auth_evidence_must_be_explicitly_synthetic(self):
        with self.assertRaises(ValueError):
            unified_findings(self.paco_evidence, {"synthetic": False, "controls": {}})

    def test_sections_keep_provenance_separate_and_include_recommendations(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        report = build_unified_report(
            self.paco_evidence, headers, cookies, authentication
        )

        self.assertIn("Actual PACO evidence: HTTP headers", report)
        self.assertIn("Actual PACO evidence: cookie attributes", report)
        self.assertIn("Synthetic authentication evidence — NOT PACO FINDINGS", report)
        self.assertIn("Synthetic fixture only:", report)
        self.assertIn("REVIEW REQUIRED", report)
        self.assertIn("NOT ASSESSED", report)
        self.assertIn("Recommended remediation", report)
        self.assertNotIn("token=URL_SECRET", report)

    def test_sensitive_values_are_never_rendered(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        report = build_unified_report(
            self.paco_evidence, headers, cookies, authentication
        )

        for secret in (
            "COOKIE_VALUE_SECRET",
            "PASSWORD_SECRET",
            "SESSION_SECRET",
        ):
            self.assertNotIn(secret, report)
        self.assertNotIn("Authorization", report)
        self.assertNotIn("X-Session-Token", report)

    def test_each_group_has_quality_and_preserves_original_statuses(self):
        groups = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        headers, cookies, authentication = groups
        for group in groups:
            for finding in group:
                self.assertIn("evidence_quality", finding)
                self.assertFalse(finding["evidence_quality"]["is_vulnerability_confirmed"])
                self.assertEqual(finding["evidence_quality"]["verification_status"], "NOT ASSESSED")
                self.assertEqual(finding["traceability"]["verification_status"], "NOT ASSESSED")
        self.assertTrue(all(item["evidence_quality"]["level"] == "INSUFFICIENT" for item in authentication))
        self.assertTrue(all(item["evidence_quality"]["synthetic_evidence"] for item in authentication))
        self.assertTrue(all(not item["evidence_quality"]["synthetic_evidence"] for item in headers + cookies))

    def test_quality_booleans_render_as_yes_no_and_output_path_is_unchanged(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        findings = headers + cookies + authentication
        for synthetic in (False, True):
            for verification_present in (False, True):
                findings[0]["evidence_quality"]["synthetic_evidence"] = synthetic
                findings[0]["evidence_quality"]["independent_verification_record_present"] = verification_present
                findings[0]["presentation"]["evidence_quality"] = findings[0]["evidence_quality"]
                report = build_unified_report(
                    self.paco_evidence, headers, cookies, authentication
                )
                self.assertIn(
                    "<strong>Synthetic evidence:</strong> "
                    + ("Yes" if synthetic else "No"), report
                )
                self.assertIn(
                    "<strong>Independent verification record present:</strong> "
                    + ("Yes" if verification_present else "No"), report
                )
        self.assertEqual(REPORT_FILE.name, "paco_security_report.html")

    def test_every_finding_has_traceable_metadata_without_inferred_verification(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        all_findings = headers + cookies + authentication
        expected_fields = {
            "evidence_source",
            "evidence_file",
            "collection_timestamp",
            "assessment_scope",
            "verification_status",
            "limitations",
        }

        self.assertTrue(all_findings)
        for finding in all_findings:
            metadata = finding["traceability"]
            self.assertEqual(set(metadata), expected_fields)
            self.assertIn(metadata["verification_status"], VERIFICATION_STATUSES)
            self.assertEqual(metadata["verification_status"], "NOT ASSESSED")
            self.assertTrue(metadata["assessment_scope"])
            self.assertTrue(metadata["limitations"])

        self.assertTrue(all("paco_header_report.json" in item["traceability"]["evidence_file"] for item in headers))
        self.assertTrue(all("paco_login_headers.json" in item["traceability"]["evidence_file"] for item in cookies))
        self.assertTrue(all("authentication_sample.json" in item["traceability"]["evidence_file"] for item in authentication))
        self.assertTrue(all(item["traceability"]["collection_timestamp"] is None for item in headers + cookies))
        self.assertTrue(all("synthetic" in item["traceability"]["evidence_source"].lower() for item in authentication))

    def test_html_exposes_traceability_fields_and_does_not_call_server_date_collection_time(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        report = build_unified_report(
            self.paco_evidence, headers, cookies, authentication
        )

        for label in (
            "Evidence source",
            "Evidence file",
            "Collection timestamp",
            "Assessment scope",
            "Verification status",
            "Limitations",
            "NOT ASSESSED",
            "Not recorded",
        ):
            self.assertIn(label, report)
        self.assertIn("Sat, 05 Dec 2026 10:24:13 GMT", report)
        self.assertIn("Collection time is not recorded", report)

    def test_traceability_values_are_visible_for_each_evidence_section(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        report = build_unified_report(
            self.paco_evidence, headers, cookies, authentication
        )

        self.assertNotIn("<details", report)
        self.assertNotIn("<summary", report)
        for visible_value in (
            "PACO header analyzer report",
            "reports/paco_header_report.json",
            "Saved PACO cookie attribute metadata",
            "evidence/paco_login_headers.json",
            "Synthetic authentication control fixture",
            "evidence/authentication_sample.json",
            "One unauthenticated login response; HTTP security-header presence review.",
            "Synthetic control assertions only; no real service or authentication flow was assessed.",
            "NOT ASSESSED",
            "Not recorded",
        ):
            self.assertIn(visible_value, report)

    def test_recorded_collection_timestamp_is_displayed_verbatim(self):
        evidence = dict(self.paco_evidence)
        evidence["collected_at"] = "2026-01-02T03:04:05Z"
        headers, cookies, authentication = unified_findings(
            evidence, self.synthetic_auth, build_header_report(evidence)
        )
        report = build_unified_report(evidence, headers, cookies, authentication)

        self.assertIn("2026-01-02T03:04:05Z", report)
        self.assertIn("Not recorded", report)

    def test_finding_presentation_has_five_distinct_sections(self):
        headers, cookies, authentication = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        report = build_unified_report(
            self.paco_evidence, headers, cookies, authentication
        )
        expected_fields = {
            "observed_evidence",
            "security_interpretation",
            "verification_steps_required",
            "potential_impact_unconfirmed",
            "recommended_remediation",
            "evidence_quality",
        }

        for finding in headers + cookies + authentication:
            self.assertEqual(set(finding["presentation"]), expected_fields)
            self.assertIn("unconfirmed", finding["presentation"]["potential_impact_unconfirmed"].lower())

        for heading in (
            "Observed evidence",
            "Security interpretation",
            "Verification steps required",
            "Potential impact (unconfirmed)",
            "Recommended remediation",
            "Evidence Quality",
            "Quality level:",
            "Explanation/reasons:",
            "Synthetic evidence:",
            "Independent verification record present:",
        ):
            self.assertIn(heading, report)
        self.assertIn("Unconfirmed: no impact to a real service can be inferred from synthetic fixture data.", report)

    def test_new_finding_sections_remain_html_escaped(self):
        evidence = dict(self.paco_evidence)
        evidence["headers"] = {"Content-Security-Policy": "<script>alert(1)</script>"}
        headers, cookies, authentication = unified_findings(
            evidence, self.synthetic_auth, build_header_report(evidence)
        )
        report = build_unified_report(evidence, headers, cookies, authentication)

        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)
        self.assertNotIn("<script>alert(1)</script>", report)

    def test_generated_paco_header_report_is_the_unified_report_source(self):
        with EVIDENCE_FILE.open("r", encoding="utf-8") as file:
            paco_evidence = json.load(file)
        header_report = load_paco_header_report()
        headers, cookies, authentication = unified_findings(
            paco_evidence, self.synthetic_auth, header_report
        )
        report = build_unified_report(
            paco_evidence, headers, cookies, authentication
        )

        self.assertEqual(header_report["target"], paco_evidence["url"])
        self.assertEqual(PACO_HEADER_REPORT_FILE.name, "paco_header_report.json")
        self.assertNotIn("example.test", report)

    def test_sample_header_report_is_rejected_for_paco_evidence(self):
        sample_path = Path(__file__).resolve().parent.parent / "evidence" / "sample_headers.json"
        with sample_path.open("r", encoding="utf-8") as file:
            sample_evidence = json.load(file)
        with EVIDENCE_FILE.open("r", encoding="utf-8") as file:
            paco_evidence = json.load(file)
        sample_report = build_header_report(sample_evidence)

        with self.assertRaisesRegex(ValueError, "target does not match"):
            unified_findings(paco_evidence, self.synthetic_auth, sample_report)


if __name__ == "__main__":
    unittest.main()
