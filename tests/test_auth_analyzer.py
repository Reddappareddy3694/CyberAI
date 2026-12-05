import unittest

from agent.auth_analyzer import analyze_authentication, build_report


class AuthenticationAnalyzerTests(unittest.TestCase):
    def test_explicit_true_false_and_unknown_are_classified_deterministically(self):
        findings = analyze_authentication(
            {
                "controls": {
                    "mfa_available": True,
                    "mfa_required_for_staff": False,
                    "login_rate_limiting_documented": None,
                }
            }
        )
        by_control = {item["control"]: item for item in findings}

        self.assertEqual(by_control["mfa_available"]["status"], "OBSERVED")
        self.assertEqual(by_control["mfa_required_for_staff"]["status"], "REVIEW REQUIRED")
        self.assertEqual(by_control["login_rate_limiting_documented"]["status"], "NOT ASSESSED")

    def test_missing_and_non_boolean_values_are_not_assessed(self):
        findings = analyze_authentication({"controls": {"mfa_available": 1}})
        by_control = {item["control"]: item for item in findings}

        self.assertEqual(by_control["mfa_available"]["status"], "NOT ASSESSED")
        self.assertEqual(by_control["logout_invalidation_documented"]["status"], "NOT ASSESSED")

    def test_report_declares_offline_scope_and_counts(self):
        evidence = {"synthetic": True, "controls": {"mfa_available": True}}
        findings = analyze_authentication(evidence)
        report = build_report(evidence, findings)

        self.assertFalse(report["network_requests_made"])
        self.assertFalse(report["credentials_or_session_data_processed"])
        self.assertEqual(report["summary"]["OBSERVED"], 1)
        self.assertEqual(report["summary"]["NOT ASSESSED"], 6)

    def test_invalid_evidence_shape_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_authentication({"controls": []})


if __name__ == "__main__":
    unittest.main()
