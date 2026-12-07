import unittest
import json
import contextlib
import io
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
import tempfile

from agent.report_generator import (
    PACO_HEADER_REPORT_FILE,
    REPORT_FILE,
    VERIFICATION_STATUSES,
    build_unified_report,
    unified_findings,
    main as report_main,
)
from agent.header_analyzer import build_report as build_header_report


class UnifiedReportTests(unittest.TestCase):
    def setUp(self):
        self._synthetic_project = tempfile.TemporaryDirectory()
        self.addCleanup(self._synthetic_project.cleanup)
        project_root = Path(self._synthetic_project.name)
        for relative in ("evidence", "reports"):
            (project_root / relative).mkdir(parents=True, exist_ok=True)
        for name, value in (
            ("BASE_DIR", project_root),
            ("EVIDENCE_FILE", project_root / "evidence" / "paco_login_headers.json"),
            ("AUTH_EVIDENCE_FILE", project_root / "evidence" / "authentication_sample.json"),
            ("PACO_HEADER_REPORT_FILE", project_root / "reports" / "paco_header_report.json"),
            ("REPORT_FILE", project_root / "reports" / "paco_security_report.html"),
        ):
            patcher = patch(f"agent.report_generator.{name}", value)
            patcher.start()
            self.addCleanup(patcher.stop)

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
        (project_root / "evidence" / "paco_login_headers.json").write_text(
            json.dumps(self.paco_evidence), encoding="utf-8"
        )
        (project_root / "evidence" / "authentication_sample.json").write_text(
            json.dumps(self.synthetic_auth), encoding="utf-8"
        )
        (project_root / "reports" / "paco_header_report.json").write_text(
            json.dumps(self.header_report), encoding="utf-8"
        )

    def test_report_entry_function_writes_compatible_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "evidence" / "paco_login_headers.json"
            auth = root / "evidence" / "authentication_sample.json"
            header_path = root / "reports" / "paco_header_report.json"
            output = root / "reports" / "paco_security_report.html"
            for path, payload in (
                (evidence, self.paco_evidence),
                (auth, self.synthetic_auth),
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(payload), encoding="utf-8")
            header_path.parent.mkdir(parents=True, exist_ok=True)
            header_path.write_text(json.dumps(self.header_report), encoding="utf-8")
            with patch("agent.report_generator.BASE_DIR", root), \
                 patch("agent.report_generator.EVIDENCE_FILE", evidence), \
                 patch("agent.report_generator.AUTH_EVIDENCE_FILE", auth), \
                 patch("agent.report_generator.PACO_HEADER_REPORT_FILE", header_path):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    report_main(evidence, auth, header_path, output)
            self.assertIn("REPORT GENERATION COMPLETE", stdout.getvalue())
            self.assertTrue(output.is_file())
            self.assertIn("Synthetic authentication evidence", output.read_text(encoding="utf-8"))

    def test_no_argument_cli_works_as_module_and_script_from_temp_project(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "cyberai-copy"
            agent_dir = project / "agent"
            evidence_dir = project / "evidence"
            reports_dir = project / "reports"
            for folder in (agent_dir, evidence_dir, reports_dir):
                folder.mkdir(parents=True, exist_ok=True)

            source_agent = Path(__file__).resolve().parent.parent / "agent"
            for module in (
                "report_generator.py", "assessment_config.py", "auth_analyzer.py", "cookie_analyzer.py",
                "evidence_quality.py", "evidence_provenance.py", "json_input.py",
            ):
                shutil.copy2(source_agent / module, agent_dir / module)
            (agent_dir / "__init__.py").write_text("", encoding="utf-8")

            (evidence_dir / "paco_login_headers.json").write_text(
                json.dumps(self.paco_evidence), encoding="utf-8"
            )
            (evidence_dir / "authentication_sample.json").write_text(
                json.dumps(self.synthetic_auth), encoding="utf-8"
            )
            (reports_dir / "paco_header_report.json").write_text(
                json.dumps(self.header_report), encoding="utf-8"
            )
            config_dir = project / "config"
            config_dir.mkdir()
            (config_dir / "assessment.json").write_text(json.dumps({
                "schema_version": 1,
                "scope": {"assessment_name": "CLI synthetic fixture"},
                "analyzers": {
                    "headers": False,
                    "cookies": False,
                    "authentication": False,
                },
                "report": {"include_assessment_scope": True},
            }), encoding="utf-8")

            for mode in (
                ["-m", "agent.report_generator"],
                ["agent/report_generator.py"],
                ["-m", "agent.report_generator", "--config", "config/assessment.json"],
                ["agent/report_generator.py", "--config", "config/assessment.json"],
                ["-m", "agent.report_generator", "--profile", "basic"],
                ["agent/report_generator.py", "--profile", "basic"],
                ["-m", "agent.report_generator", "--profile", "web-security"],
                ["agent/report_generator.py", "--profile", "web-security"],
                ["-m", "agent.report_generator", "--profile", "authentication-focused"],
                ["agent/report_generator.py", "--profile", "authentication-focused"],
            ):
                with self.subTest(mode=mode):
                    result = subprocess.run(
                        [sys.executable, *mode], cwd=project,
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("REPORT GENERATION COMPLETE", result.stdout)
                    self.assertIn("Findings requiring review (headers/cookies):", result.stdout)
                    self.assertIn("Total header/cookie checks:", result.stdout)
                    self.assertIn("Synthetic authentication checks:", result.stdout)
                    report_path = reports_dir / "paco_security_report.html"
                    self.assertTrue(report_path.is_file())
                    rendered = report_path.read_text(encoding="utf-8")
                    self.assertIn("CyberAI Unified Security Assessment", rendered)
                    if "--config" in mode:
                        self.assertIn("CLI synthetic fixture", rendered)
                        self.assertNotIn("Synthetic authentication evidence — NOT PACO FINDINGS", rendered)
                        self.assertNotIn("Actual PACO evidence: HTTP headers", rendered)
                    elif "--profile" in mode:
                        profile = mode[mode.index("--profile") + 1]
                        if profile == "authentication-focused":
                            self.assertIn("Findings requiring review (headers/cookies): 0", result.stdout)
                            self.assertIn("Total header/cookie checks: 0", result.stdout)
                            self.assertNotIn("Synthetic authentication checks: 0", result.stdout)
                        elif profile == "basic":
                            self.assertNotIn("Total header/cookie checks: 0", result.stdout)
                            self.assertIn("Synthetic authentication checks: 0", result.stdout)
                        else:
                            self.assertNotIn("Total header/cookie checks: 0", result.stdout)
                            self.assertNotIn("Synthetic authentication checks: 0", result.stdout)
                        self.assertEqual(
                            "Actual PACO evidence: HTTP headers" in rendered,
                            profile != "authentication-focused",
                        )
                        self.assertEqual(
                            "Actual PACO evidence: cookie attributes" in rendered,
                            profile != "authentication-focused",
                        )
                        self.assertEqual(
                            "Synthetic authentication evidence — NOT PACO FINDINGS" in rendered,
                            profile != "basic",
                        )
                    else:
                        self.assertNotIn("Total header/cookie checks: 0", result.stdout)
                        self.assertNotIn("Synthetic authentication checks: 0", result.stdout)
                        self.assertIn("Synthetic authentication evidence — NOT PACO FINDINGS", rendered)

            report_path = reports_dir / "paco_security_report.html"
            before_conflict = report_path.read_bytes()
            conflict = subprocess.run(
                [sys.executable, "-m", "agent.report_generator",
                 "--config", "config/assessment.json", "--profile", "basic"],
                cwd=project, capture_output=True, text=True, check=False,
            )
            self.assertEqual(conflict.returncode, 2)
            self.assertIn("not allowed with", conflict.stderr)
            self.assertEqual(report_path.read_bytes(), before_conflict)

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
        paco_evidence = self.paco_evidence
        header_report = self.header_report
        headers, cookies, authentication = unified_findings(
            paco_evidence, self.synthetic_auth, header_report
        )
        report = build_unified_report(
            paco_evidence, headers, cookies, authentication
        )

        self.assertEqual(header_report["target"], paco_evidence["url"])
        self.assertEqual(PACO_HEADER_REPORT_FILE.name, "paco_header_report.json")
        self.assertIn("paco.example", report)

    def test_sample_header_report_is_rejected_for_paco_evidence(self):
        sample_evidence = {"url": "https://synthetic.example", "headers": {}}
        paco_evidence = self.paco_evidence
        sample_report = build_header_report(sample_evidence)

        with self.assertRaisesRegex(ValueError, "target does not match"):
            unified_findings(paco_evidence, self.synthetic_auth, sample_report)

    def test_end_to_end_synthetic_inputs_write_escaped_private_safe_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "evidence" / "paco_login_headers.json"
            auth = root / "evidence" / "authentication_sample.json"
            header_path = root / "reports" / "paco_header_report.json"
            output = root / "reports" / "paco_security_report.html"
            data = dict(self.paco_evidence)
            data["headers"] = {
                **self.paco_evidence["headers"],
                "Content-Security-Policy": "<script>alert('XSS')</script>",
            }
            auth_evidence = dict(self.synthetic_auth)
            for path, payload in ((evidence, data), (auth, auth_evidence)):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(payload), encoding="utf-8")
            header_path.parent.mkdir(parents=True, exist_ok=True)
            header_path.write_text(
                json.dumps(build_header_report(data)), encoding="utf-8"
            )

            with patch("agent.report_generator.BASE_DIR", root), \
                 patch("agent.report_generator.EVIDENCE_FILE", evidence), \
                 patch("agent.report_generator.AUTH_EVIDENCE_FILE", auth), \
                 patch("agent.report_generator.PACO_HEADER_REPORT_FILE", header_path):
                report_main(evidence, auth, header_path, output)

            rendered = output.read_text(encoding="utf-8")
            self.assertIn("Evidence Quality", rendered)
            self.assertIn("Evidence provenance validation", rendered)
            self.assertIn("Synthetic authentication evidence — NOT PACO FINDINGS", rendered)
            self.assertIn("&lt;script&gt;alert(&#x27;XSS&#x27;)&lt;/script&gt;", rendered)
            self.assertNotIn("<script>alert('XSS')</script>", rendered)
            self.assertNotIn(str(root), rendered)
            for secret in ("COOKIE_VALUE_SECRET", "PASSWORD_SECRET", "SESSION_SECRET", "URL_SECRET"):
                self.assertNotIn(secret, rendered)
            self.assertNotIn("Authorization", rendered)
            self.assertNotIn("X-Session-Token", rendered)
            self.assertIn("VALID", rendered)
            self.assertIn("reports/paco_header_report.json", rendered)

    def test_provenance_failure_does_not_change_verification_or_confirmation(self):
        groups = unified_findings(
            self.paco_evidence, self.synthetic_auth, self.header_report
        )
        before = [
            (item["status"], item["traceability"]["verification_status"],
             item["evidence_quality"]["is_vulnerability_confirmed"])
            for group in groups for item in group
        ]
        for group in groups:
            for finding in group:
                finding["traceability"]["evidence_file"] = "absent-synthetic.json"
        with tempfile.TemporaryDirectory() as directory:
            with patch("agent.report_generator.BASE_DIR", Path(directory)):
                rendered = build_unified_report(
                    self.paco_evidence, *groups
                )
        after = [
            (item["status"], item["traceability"]["verification_status"],
             item["evidence_quality"]["is_vulnerability_confirmed"])
            for group in groups for item in group
        ]
        self.assertEqual(before, after)
        self.assertIn("MISSING_FILE", rendered)
        self.assertIn("Provenance validation never changes verification status", rendered)

    def test_sensitive_csp_values_and_url_paths_are_redacted_in_html(self):
        evidence = json.loads(json.dumps(self.paco_evidence))
        evidence["url"] = "https://paco.example/reset/PATH_SECRET?token=URL_TOKEN_SECRET"
        evidence["headers"]["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'nonce-CSP_NONCE_SECRET'; "
            "report-uri https://report.example/?access_token=CSP_TOKEN_SECRET; "
            "sid=SID_SECRET; session=SESSION_KEY_SECRET; auth=AUTH_SECRET; "
            "client_secret=CLIENT_SECRET; api_token=API_TOKEN_SECRET; "
            "authorization=Bearer AUTH_BEARER_SECRET; "
            "authorization: Basic AUTH_BASIC_SECRET; "
            "SiD=CASE_SID_SECRET; AUTHORIZATION: bEaReR CASE_BEARER_SECRET; "
            "session_token=SESSION_TOKEN_SECRET; api_key=API_KEY_SECRET; "
            "password=PASSWORD_FIELD_SECRET; "
            "Bearer STANDALONE_BEARER_SECRET; Basic STANDALONE_BASIC_SECRET"
        )
        original = json.dumps(evidence, sort_keys=True)
        header_report = build_header_report(evidence)
        headers, cookies, authentication = unified_findings(
            evidence, self.synthetic_auth, header_report
        )
        rendered = build_unified_report(evidence, headers, cookies, authentication)

        for secret in (
            "PATH_SECRET", "URL_TOKEN_SECRET", "CSP_NONCE_SECRET",
            "CSP_TOKEN_SECRET", "SID_SECRET", "SESSION_KEY_SECRET", "AUTH_SECRET",
            "CLIENT_SECRET", "API_TOKEN_SECRET", "AUTH_BEARER_SECRET",
            "AUTH_BASIC_SECRET", "CASE_SID_SECRET", "CASE_BEARER_SECRET",
            "SESSION_TOKEN_SECRET", "API_KEY_SECRET",
            "PASSWORD_FIELD_SECRET", "STANDALONE_BEARER_SECRET",
            "STANDALONE_BASIC_SECRET", "COOKIE_VALUE_SECRET",
        ):
            self.assertNotIn(secret, rendered)
        self.assertIn("https://paco.example", rendered)
        self.assertIn("nonce-[REDACTED]", rendered)
        self.assertIn("access_token=[REDACTED]", rendered)
        self.assertEqual(original, json.dumps(evidence, sort_keys=True))

    def test_all_report_input_paths_reject_symlinks_outside_project(self):
        project_root = Path(self._synthetic_project.name)
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir)
            outside_evidence = outside / "evidence.json"
            outside_auth = outside / "auth.json"
            outside_headers = outside / "headers.json"
            outside_evidence.write_text(json.dumps(self.paco_evidence), encoding="utf-8")
            outside_auth.write_text(json.dumps(self.synthetic_auth), encoding="utf-8")
            outside_headers.write_text(json.dumps(self.header_report), encoding="utf-8")

            links = (
                project_root / "evidence" / "evidence_escape.json",
                project_root / "evidence" / "auth_escape.json",
                project_root / "reports" / "headers_escape.json",
            )
            try:
                for link, target in zip(links, (outside_evidence, outside_auth, outside_headers)):
                    link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is unavailable")

            internal_evidence = project_root / "evidence" / "paco_login_headers.json"
            internal_auth = project_root / "evidence" / "authentication_sample.json"
            internal_headers = project_root / "reports" / "paco_header_report.json"
            for index in range(3):
                inputs = [internal_evidence, internal_auth, internal_headers]
                inputs[index] = links[index]
                output = project_root / "reports" / f"rejected-{index}.html"
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    result = report_main(*inputs, output)
                self.assertEqual(result, 2)
                self.assertIn("outside the allowed project root", stderr.getvalue())
                self.assertNotIn(str(project_root), stderr.getvalue())
                self.assertNotIn("Traceback", stderr.getvalue())

    def test_missing_cookie_flags_remain_not_assessed(self):
        evidence = {"url": "https://synthetic.example", "headers": {},
                    "cookies": [{"name": "fixture_cookie"}]}
        header_report = {"target": evidence["url"], "findings": []}
        _, cookies, _ = unified_findings(
            evidence, {"synthetic": True, "controls": {}}, header_report
        )
        self.assertEqual([item["status"] for item in cookies], ["NOT ASSESSED"] * 3)


if __name__ == "__main__":
    unittest.main()
