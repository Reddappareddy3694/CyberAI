import json
import unittest

from agent.assessment_planner import build_plan
from agent.auth_analyzer import analyze_authentication
from agent.cookie_analyzer import analyze_cookies
from agent.header_analyzer import analyze_headers


class AssessmentPlannerTests(unittest.TestCase):
    def setUp(self):
        self.paco = {
            "url": "https://example.invalid/login?token=URL_SECRET",
            "headers": {
                "Content-Security-Policy": "default-src 'self'",
                "Authorization": "PASSWORD_SECRET",
                "Set-Cookie": "COOKIE_VALUE_SECRET",
            },
            "cookies": [
                {
                    "name": "COOKIE_NAME_SECRET",
                    "secure": False,
                    "httponly": True,
                    "samesite": None,
                    "value": "COOKIE_VALUE_SECRET",
                }
            ],
            "cookie_values": "COOKIE_VALUE_SECRET",
            "password": "PASSWORD_SECRET",
        }
        self.synthetic_auth = {
            "synthetic": True,
            "controls": {
                "mfa_available": True,
                "mfa_required_for_staff": False,
                "account_lockout_policy_documented": None,
            },
            "password": "PASSWORD_SECRET",
            "session_token": "SESSION_SECRET",
        }

    def build(self):
        return build_plan(
            self.paco,
            self.synthetic_auth,
            paco_evidence_file="evidence/paco_fixture.json",
            synthetic_evidence_file="evidence/auth_fixture.json",
        )

    def test_actual_and_synthetic_evidence_are_separate(self):
        sections = self.build()["sections"]
        actual = sections["actual_paco_evidence"]
        synthetic = sections["synthetic_authentication_evidence"]

        self.assertFalse(actual["synthetic"])
        self.assertTrue(synthetic["synthetic"])
        self.assertFalse(synthetic["applies_to_actual_paco"])
        self.assertNotEqual(actual["evidence_file"], synthetic["evidence_file"])
        actual_auth = [
            item for item in actual["checks_needing_more_evidence"]
            if item["check"] == "mfa_available"
        ]
        self.assertEqual(len(actual_auth), 1)
        self.assertEqual(actual_auth[0]["analyzer_status"], "NOT ASSESSED")
        self.assertIn("No PACO-specific", actual_auth[0]["observed_evidence"])

    def test_analyzer_statuses_are_preserved(self):
        plan = self.build()
        sections = plan["sections"]
        expected_headers = {item["header"]: item["status"] for item in analyze_headers(self.paco)}
        actual_checks = sections["actual_paco_evidence"]["checks_needing_more_evidence"]
        actual_headers = {item["check"]: item["analyzer_status"] for item in actual_checks}
        self.assertEqual(
            {name: actual_headers[name] for name in expected_headers},
            expected_headers,
        )

        expected_auth = {item["control"]: item["status"] for item in analyze_authentication(self.synthetic_auth)}
        synthetic_checks = sections["synthetic_authentication_evidence"]["checks_needing_more_evidence"]
        actual_auth = {item["check"]: item["analyzer_status"] for item in synthetic_checks}
        self.assertEqual(actual_auth, expected_auth)
        self.assertTrue(all(item["verification_status"] == "NOT ASSESSED" for item in synthetic_checks))

    def test_missing_evidence_is_explained_for_all_planned_checks(self):
        plan = self.build()
        for section in plan["sections"].values():
            for item in section["checks_needing_more_evidence"]:
                self.assertTrue(item["needs_more_evidence"])
                self.assertTrue(item["missing_evidence"])
                self.assertTrue(item["why_verification_is_incomplete"])
                self.assertTrue(item["safe_verification_steps"])

        actual_checks = plan["sections"]["actual_paco_evidence"]["checks_needing_more_evidence"]
        self.assertIn("csp-frame-ancestors", {item["check"] for item in actual_checks})
        self.assertTrue(any("frame-ancestors was not detected" in item["observed_evidence"] for item in actual_checks))

    def test_plan_excludes_sensitive_data_and_has_no_live_testing_capability(self):
        serialized = json.dumps(self.build())
        for secret in (
            "URL_SECRET",
            "COOKIE_VALUE_SECRET",
            "PASSWORD_SECRET",
            "SESSION_SECRET",
            "COOKIE_NAME_SECRET",
            "Authorization",
            "Set-Cookie",
        ):
            self.assertNotIn(secret, serialized)

        policy = self.build()["execution_policy"]
        self.assertTrue(policy["plan_only"])
        self.assertFalse(policy["network_requests_enabled"])
        self.assertEqual(policy["live_testing_functionality"], "NOT IMPLEMENTED")
        self.assertFalse(policy["live_testing_performed"])
        self.assertTrue(policy["human_approval_required_before_any_live_testing"])

    def test_cookie_planning_uses_analyzer_without_copying_cookie_values(self):
        analyzer_output = analyze_cookies(self.paco["cookies"])
        planned_cookies = [
            item for item in self.build()["sections"]["actual_paco_evidence"]["checks_needing_more_evidence"]
            if item["check"].startswith("cookie_")
        ]
        self.assertEqual(len(planned_cookies), len(analyzer_output) * 3)
        self.assertTrue(any(item["analyzer_status"] == "REVIEW" for item in planned_cookies))
        self.assertTrue(all("COOKIE_NAME_SECRET" not in json.dumps(item) for item in planned_cookies))


if __name__ == "__main__":
    unittest.main()
