import json
import contextlib
import io
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from agent.assessment_config import (
    ASSESSMENT_PROFILES, DEFAULT_CONFIG, load_config, resolve_profile,
    validate_config,
)
from agent.header_analyzer import build_report as build_header_report
from agent.report_generator import main as report_main, unified_findings


class AssessmentConfigTests(unittest.TestCase):
    def test_optional_settings_use_safe_defaults(self):
        self.assertEqual(validate_config({"schema_version": 1}), DEFAULT_CONFIG)

    def test_scope_and_analyzers_are_validated_and_merged(self):
        actual = validate_config({
            "schema_version": 1,
            "scope": {"assessment_name": "Fixture review", "in_scope": ["Saved JSON"]},
            "analyzers": {"cookies": False},
        })
        self.assertEqual(actual["scope"]["assessment_name"], "Fixture review")
        self.assertFalse(actual["analyzers"]["cookies"])
        self.assertTrue(actual["analyzers"]["headers"])
        self.assertTrue(actual["analyzers"]["authentication"])

    def test_profiles_have_exact_analyzers_and_existing_config_defaults(self):
        expected = {
            "basic": {"headers": True, "cookies": True, "authentication": False},
            "web-security": {"headers": True, "cookies": True, "authentication": True},
            "authentication-focused": {
                "headers": False, "cookies": False, "authentication": True,
            },
        }
        self.assertEqual(ASSESSMENT_PROFILES, expected)
        for name, analyzers in expected.items():
            with self.subTest(profile=name):
                resolved = resolve_profile(name)
                self.assertEqual(resolved["analyzers"], analyzers)
                self.assertEqual(resolved["scope"], DEFAULT_CONFIG["scope"])
                self.assertEqual(resolved["report"], DEFAULT_CONFIG["report"])

    def test_unknown_profile_is_rejected_with_supported_choices(self):
        with self.assertRaisesRegex(ValueError, "Unsupported assessment profile.*basic.*web-security.*authentication-focused"):
            resolve_profile("unknown")

    def test_unknown_keys_versions_and_types_have_setting_specific_errors(self):
        cases = (
            ({"schema_version": 1, "typo": True}, "root.typo"),
            ({"schema_version": 1, "analyzers": {"header": True}}, "analyzers.header"),
            ({"schema_version": 1, "report": {"include_empty_sections": "false"}}, "report.include_empty_sections"),
            ({"schema_version": True}, "schema_version"),
            ({"schema_version": 2}, "schema_version"),
            ({"schema_version": 1, "scope": {"in_scope": "saved files"}}, "scope.in_scope"),
        )
        for document, message in cases:
            with self.subTest(document=document):
                with self.assertRaisesRegex(ValueError, message.replace(".", r"\.")):
                    validate_config(document)

    def test_config_file_uses_project_containment_and_bounded_json_loader(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            config = root / "assessment.json"
            config.write_text('{"schema_version": 1}', encoding="utf-8")
            self.assertEqual(load_config(config, root), DEFAULT_CONFIG)
            external = Path(outside) / "outside.json"
            external.write_text('{"schema_version": 1}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "outside the allowed project root"):
                load_config(external, root)

    def test_malformed_configuration_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "malformed.json"
            config.write_text('{"schema_version": 1,', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "malformed JSON"):
                load_config(config, root)

    def test_oversized_configuration_is_rejected_before_reading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "oversized.json"
            config.write_bytes(b" " * (5 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "exceeds the maximum JSON input size"):
                load_config(config, root)

    def test_configuration_symlink_escape_is_rejected_where_supported(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            external = Path(outside) / "assessment.json"
            external.write_text('{"schema_version": 1}', encoding="utf-8")
            link = root / "assessment-link.json"
            try:
                link.symlink_to(external)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is unavailable")
            with self.assertRaisesRegex(ValueError, "outside the allowed project root"):
                load_config(link, root)

    def test_disabled_analyzers_skip_calls_and_report_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for folder in ("evidence", "reports", "config"):
                (root / folder).mkdir()
            evidence = {"url": "https://fixture.invalid", "status_code": 200,
                        "headers": {"Content-Security-Policy": "default-src 'self'"},
                        "cookies": "intentionally-invalid-when-disabled"}
            auth = {"synthetic": True, "controls": {}}
            header_report = build_header_report(evidence)
            paths = {
                "EVIDENCE_FILE": root / "evidence" / "evidence.json",
                "AUTH_EVIDENCE_FILE": root / "evidence" / "auth.json",
                "PACO_HEADER_REPORT_FILE": root / "reports" / "headers.json",
                "REPORT_FILE": root / "reports" / "report.html",
            }
            for key, payload in (("EVIDENCE_FILE", evidence), ("AUTH_EVIDENCE_FILE", auth),
                                 ("PACO_HEADER_REPORT_FILE", header_report)):
                paths[key].write_text(json.dumps(payload), encoding="utf-8")
            config_path = root / "config" / "assessment.json"
            config_path.write_text(json.dumps({
                "schema_version": 1,
                "scope": {"assessment_name": "Synthetic test"},
                "analyzers": {"headers": False, "cookies": False,
                              "authentication": False},
                "report": {"include_assessment_scope": True},
            }), encoding="utf-8")
            with patch("agent.report_generator.BASE_DIR", root), \
                    patch("agent.report_generator.EVIDENCE_FILE", paths["EVIDENCE_FILE"]), \
                    patch("agent.report_generator.AUTH_EVIDENCE_FILE", paths["AUTH_EVIDENCE_FILE"]), \
                    patch("agent.report_generator.PACO_HEADER_REPORT_FILE", paths["PACO_HEADER_REPORT_FILE"]), \
                    patch("agent.report_generator.REPORT_FILE", paths["REPORT_FILE"]), \
                    patch("agent.report_generator.analyze_authentication", side_effect=AssertionError("ran")), \
                    patch("agent.report_generator.run_cookie_analyzer", side_effect=AssertionError("ran")), \
                    patch("agent.report_generator.validate_cookies", side_effect=AssertionError("ran")), \
                    patch("agent.report_generator.validate_header_report", side_effect=AssertionError("ran")):
                self.assertEqual(report_main(
                    paths["EVIDENCE_FILE"], paths["AUTH_EVIDENCE_FILE"],
                    paths["PACO_HEADER_REPORT_FILE"], paths["REPORT_FILE"],
                    config_path=config_path,
                ), 0)
            output = paths["REPORT_FILE"].read_text(encoding="utf-8")
            self.assertIn("Synthetic test", output)
            self.assertNotIn("Actual PACO evidence: HTTP headers", output)
            self.assertNotIn("cookie attributes", output)
            self.assertNotIn("Synthetic authentication evidence", output)

    def test_each_analyzer_switch_independently_skips_its_reader_and_analysis(self):
        disabled_calls = {
            "headers": ("load_paco_header_report", "validate_header_report"),
            "cookies": ("validate_cookies", "run_cookie_analyzer"),
            "authentication": ("load_auth_evidence", "analyze_authentication"),
        }
        for disabled_name, call_names in disabled_calls.items():
            with self.subTest(analyzer=disabled_name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for folder in ("evidence", "reports", "config"):
                    (root / folder).mkdir()
                evidence = {
                    "url": "https://fixture.invalid", "status_code": 200,
                    "headers": {"Content-Security-Policy": "default-src 'self'"},
                    "cookies": [{"name": "fixture", "secure": False}],
                }
                authentication = {"synthetic": True, "controls": {}}
                header_report = build_header_report(evidence)
                evidence_path = root / "evidence" / "evidence.json"
                auth_path = root / "evidence" / "auth.json"
                header_path = root / "reports" / "headers.json"
                output_path = root / "reports" / "report.html"
                evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
                auth_path.write_text(json.dumps(authentication), encoding="utf-8")
                header_path.write_text(json.dumps(header_report), encoding="utf-8")
                config_path = root / "config" / "assessment.json"
                config_path.write_text(json.dumps({
                    "schema_version": 1,
                    "analyzers": {disabled_name: False},
                }), encoding="utf-8")

                with patch("agent.report_generator.BASE_DIR", root), \
                        patch("agent.report_generator.EVIDENCE_FILE", evidence_path), \
                        patch("agent.report_generator.AUTH_EVIDENCE_FILE", auth_path), \
                        patch("agent.report_generator.PACO_HEADER_REPORT_FILE", header_path), \
                        patch("agent.report_generator.REPORT_FILE", output_path), \
                        ExitStack() as stack:
                    for call_name in call_names:
                        stack.enter_context(patch(
                            f"agent.report_generator.{call_name}",
                            side_effect=AssertionError(f"disabled {disabled_name} path ran"),
                        ))
                    with contextlib.redirect_stdout(io.StringIO()):
                        result = report_main(
                            evidence_path, auth_path, header_path, output_path,
                            config_path=config_path,
                        )
                self.assertEqual(result, 0)
                rendered = output_path.read_text(encoding="utf-8")
                section_labels = {
                    "headers": "Actual PACO evidence: HTTP headers",
                    "cookies": "Actual PACO evidence: cookie attributes",
                    "authentication": "Synthetic authentication evidence — NOT PACO FINDINGS",
                }
                self.assertNotIn(section_labels[disabled_name], rendered)

    def test_each_profile_runs_in_temp_project_and_skips_disabled_paths(self):
        disabled_calls = {
            "basic": ("load_auth_evidence", "analyze_authentication"),
            "web-security": (),
            "authentication-focused": (
                "load_paco_header_report", "validate_header_report",
                "validate_cookies", "run_cookie_analyzer",
            ),
        }
        section_labels = {
            "headers": "Actual PACO evidence: HTTP headers",
            "cookies": "Actual PACO evidence: cookie attributes",
            "authentication": "Synthetic authentication evidence — NOT PACO FINDINGS",
        }
        for profile in ASSESSMENT_PROFILES:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for folder in ("evidence", "reports"):
                    (root / folder).mkdir()
                evidence = {
                    "url": "https://fixture.invalid", "status_code": 200,
                    "headers": {"Content-Security-Policy": "default-src 'self'"},
                    "cookies": [{"name": "fixture", "secure": False}],
                }
                authentication = {
                    "synthetic": True,
                    "controls": {"mfa_available": False},
                }
                header_report = build_header_report(evidence)
                evidence_path = root / "evidence" / "evidence.json"
                auth_path = root / "evidence" / "auth.json"
                header_path = root / "reports" / "headers.json"
                output_path = root / "reports" / "report.html"
                evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
                auth_path.write_text(json.dumps(authentication), encoding="utf-8")
                header_path.write_text(json.dumps(header_report), encoding="utf-8")

                with patch("agent.report_generator.BASE_DIR", root), \
                        patch("agent.report_generator.EVIDENCE_FILE", evidence_path), \
                        patch("agent.report_generator.AUTH_EVIDENCE_FILE", auth_path), \
                        patch("agent.report_generator.PACO_HEADER_REPORT_FILE", header_path), \
                        patch("agent.report_generator.REPORT_FILE", output_path), \
                        ExitStack() as stack:
                    for call_name in disabled_calls[profile]:
                        stack.enter_context(patch(
                            f"agent.report_generator.{call_name}",
                            side_effect=AssertionError(f"disabled {profile} path ran"),
                        ))
                    with contextlib.redirect_stdout(io.StringIO()):
                        result = report_main(
                            evidence_path, auth_path, header_path, output_path,
                            profile=profile,
                        )
                self.assertEqual(result, 0)
                rendered = output_path.read_text(encoding="utf-8")
                self.assertEqual(section_labels["headers"] in rendered,
                                 ASSESSMENT_PROFILES[profile]["headers"])
                self.assertEqual(section_labels["cookies"] in rendered,
                                 ASSESSMENT_PROFILES[profile]["cookies"])
                self.assertEqual(section_labels["authentication"] in rendered,
                                 ASSESSMENT_PROFILES[profile]["authentication"])

    def test_profiles_preserve_active_analyzer_classifications_and_verification(self):
        evidence = {
            "url": "https://fixture.invalid", "status_code": 200,
            "headers": {"Content-Security-Policy": "default-src 'self'"},
            "cookies": [{"name": "fixture", "secure": False}],
        }
        authentication = {
            "synthetic": True,
            "controls": {"mfa_available": False},
        }
        header_report = build_header_report(evidence)
        baseline = unified_findings(evidence, authentication, header_report)

        for profile, switches in ASSESSMENT_PROFILES.items():
            with self.subTest(profile=profile):
                selected = unified_findings(
                    evidence, authentication, header_report, switches
                )
                for index, enabled in enumerate(
                    (switches["headers"], switches["cookies"], switches["authentication"])
                ):
                    if not enabled:
                        self.assertEqual(selected[index], [])
                        continue
                    signature = lambda group: [
                        (item["title"], item["status"],
                         item["traceability"]["verification_status"],
                         item["evidence_quality"]["is_vulnerability_confirmed"])
                        for item in group
                    ]
                    self.assertEqual(signature(selected[index]), signature(baseline[index]))

    def test_profile_and_config_conflict_fails_before_reads_or_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "assessment.json"
            report_path = root / "reports" / "report.html"
            with patch("agent.report_generator.BASE_DIR", root), \
                    patch("agent.report_generator.load_config", side_effect=AssertionError("config read")) as config_reader, \
                    patch("agent.report_generator.load_evidence", side_effect=AssertionError("evidence read")) as evidence_reader, \
                    patch("agent.report_generator.load_auth_evidence", side_effect=AssertionError("auth read")) as auth_reader, \
                    patch("agent.report_generator.load_paco_header_report", side_effect=AssertionError("headers read")) as header_reader, \
                    patch("agent.report_generator.analyze_authentication", side_effect=AssertionError("auth analyzer")) as auth_analyzer, \
                    patch("agent.report_generator.run_cookie_analyzer", side_effect=AssertionError("cookie analyzer")) as cookie_analyzer, \
                    patch("agent.report_generator.validate_cookies", side_effect=AssertionError("cookie validation")) as cookie_validator, \
                    patch("agent.report_generator.validate_header_report", side_effect=AssertionError("header analysis")) as header_validator, \
                    contextlib.redirect_stderr(io.StringIO()):
                result = report_main(
                    report_file=report_path, config_path=config_path, profile="basic"
                )
            self.assertEqual(result, 2)
            for dependency in (config_reader, evidence_reader, auth_reader,
                               header_reader, auth_analyzer, cookie_analyzer,
                               cookie_validator, header_validator):
                dependency.assert_not_called()
            self.assertFalse(report_path.exists())
            self.assertFalse(report_path.parent.exists())

    def test_cookie_validation_follows_switch_and_header_validation_remains_active(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for folder in ("evidence", "reports", "config"):
                (root / folder).mkdir()
            evidence_path = root / "evidence" / "evidence.json"
            auth_path = root / "evidence" / "auth.json"
            header_path = root / "reports" / "headers.json"
            output_path = root / "reports" / "report.html"
            auth_path.write_text(json.dumps({"synthetic": True, "controls": {}}), encoding="utf-8")
            header_path.write_text(json.dumps({"target": "https://fixture.invalid", "findings": []}), encoding="utf-8")

            def run_configured_case(case_name, evidence, analyzers, expected_result):
                evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
                config_path = root / "config" / f"{case_name}.json"
                config_path.write_text(json.dumps({
                    "schema_version": 1,
                    "analyzers": analyzers,
                }), encoding="utf-8")
                with patch("agent.report_generator.BASE_DIR", root), \
                        patch("agent.report_generator.EVIDENCE_FILE", evidence_path), \
                        patch("agent.report_generator.AUTH_EVIDENCE_FILE", auth_path), \
                        patch("agent.report_generator.PACO_HEADER_REPORT_FILE", header_path), \
                        patch("agent.report_generator.REPORT_FILE", output_path), \
                        contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    result = report_main(
                        evidence_path, auth_path, header_path, output_path,
                        config_path=config_path,
                    )
                self.assertEqual(result, expected_result)

            base = {"url": "https://fixture.invalid", "headers": {},
                    "cookies": "malformed-cookie-metadata"}
            run_configured_case(
                "cookies-disabled", base,
                {"headers": True, "cookies": False, "authentication": False}, 0,
            )
            run_configured_case(
                "cookies-enabled", base,
                {"headers": False, "cookies": True, "authentication": False}, 2,
            )
            invalid_headers = dict(base)
            invalid_headers["headers"] = {"Invalid Header Name": "value"}
            run_configured_case(
                "headers-enabled", invalid_headers,
                {"headers": True, "cookies": False, "authentication": False}, 2,
            )

    def test_invalid_config_fails_before_evidence_or_report_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "bad.json"
            config.write_text('{"schema_version": 1, "unsupported": true}', encoding="utf-8")
            with patch("agent.report_generator.BASE_DIR", root), \
                    patch("agent.report_generator.load_evidence", side_effect=AssertionError("evidence read")) as evidence_reader, \
                    patch("agent.report_generator.validate_cookies", side_effect=AssertionError("cookie validation")) as cookie_validator, \
                    patch("agent.report_generator.load_auth_evidence", side_effect=AssertionError("auth read")) as auth_reader, \
                    patch("agent.report_generator.load_paco_header_report", side_effect=AssertionError("headers read")) as header_reader, \
                    patch("agent.report_generator.analyze_authentication", side_effect=AssertionError("auth analyzer")) as auth_analyzer, \
                    patch("agent.report_generator.run_cookie_analyzer", side_effect=AssertionError("cookie analyzer")) as cookie_analyzer, \
                    patch("agent.report_generator.validate_header_report", side_effect=AssertionError("header analyzer")) as header_analyzer, \
                    contextlib.redirect_stderr(io.StringIO()):
                report_dir = root / "reports"
                report_path = report_dir / "report.html"
                result = report_main(report_file=report_path, config_path=config)
                self.assertEqual(result, 2)
                for dependency in (evidence_reader, cookie_validator, auth_reader, header_reader,
                                   auth_analyzer, cookie_analyzer, header_analyzer):
                    dependency.assert_not_called()
                self.assertFalse(report_path.exists())
                self.assertFalse(report_dir.exists())


if __name__ == "__main__":
    unittest.main()
