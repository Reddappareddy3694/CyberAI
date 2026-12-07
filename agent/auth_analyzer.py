"""Offline, deterministic review of supplied authentication control evidence.

This module reads local JSON only. It does not make network requests or handle
credentials, cookies, tokens, or sessions.
"""

import argparse
import json
import sys
from pathlib import Path

if __package__:
    from .json_input import JSONInputError, load_json_file, valid_text, valid_timestamp
else:  # Support the existing direct script entry point.
    from json_input import JSONInputError, load_json_file, valid_text, valid_timestamp


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE_FILE = BASE_DIR / "evidence" / "authentication_sample.json"
DEFAULT_REPORT_FILE = BASE_DIR / "reports" / "authentication_report.json"

CHECKS = (
    (
        "mfa_available",
        "Multi-factor authentication availability",
        "Document whether a second factor is available for user accounts.",
    ),
    (
        "mfa_required_for_staff",
        "Multi-factor authentication requirement for staff",
        "Document whether staff accounts require multi-factor authentication.",
    ),
    (
        "login_rate_limiting_documented",
        "Login rate limiting",
        "Review and document controls that limit repeated login attempts.",
    ),
    (
        "account_lockout_policy_documented",
        "Account lockout policy",
        "Document the policy for handling repeated failed login attempts.",
    ),
    (
        "session_timeout_documented",
        "Session timeout policy",
        "Document the expected inactivity timeout and reauthentication behavior.",
    ),
    (
        "logout_invalidation_documented",
        "Logout invalidation behavior",
        "Document whether logout invalidates the authenticated session.",
    ),
    (
        "password_reset_identity_verification_documented",
        "Password reset identity verification",
        "Document how identity is verified during password recovery.",
    ),
)


def validate_authentication_evidence(evidence):
    """Validate the authentication fixture envelope without inferring controls."""
    if not isinstance(evidence, dict):
        raise ValueError("Evidence must be a JSON object.")

    if "synthetic" in evidence and type(evidence["synthetic"]) is not bool:
        raise ValueError("Evidence field 'synthetic' must be a boolean when supplied.")
    if "evidence_source" in evidence and not valid_text(evidence["evidence_source"]):
        raise ValueError("Evidence field 'evidence_source' must be valid UTF-8 text.")
    if "collected_at" in evidence and evidence["collected_at"] is not None and not valid_timestamp(evidence["collected_at"]):
        raise ValueError("Evidence field 'collected_at' must be an ISO 8601 timestamp or null.")

    supplied = evidence.get("controls", {})
    if not isinstance(supplied, dict):
        raise ValueError("Evidence field 'controls' must be a JSON object.")
    return supplied


def analyze_authentication(evidence):
    """Return review findings using only explicit boolean evidence fields."""
    supplied = validate_authentication_evidence(evidence)

    findings = []
    for field, title, recommendation in CHECKS:
        value = supplied.get(field)
        if type(value) is bool:
            status = "OBSERVED" if value else "REVIEW REQUIRED"
            evidence_text = (
                f"Synthetic evidence explicitly records {field} as "
                f"{str(value).lower()}."
            )
        else:
            status = "NOT ASSESSED"
            evidence_text = f"No explicit boolean evidence was supplied for {field}."

        findings.append(
            {
                "category": "Authentication",
                "control": field,
                "title": title,
                "status": status,
                "evidence": evidence_text,
                "recommendation": recommendation,
            }
        )

    return findings


def build_report(evidence, findings):
    """Build a report without copying arbitrary input or sensitive data."""
    validate_authentication_evidence(evidence)
    if not isinstance(findings, list):
        raise ValueError("Findings must be a list.")
    counts = {"OBSERVED": 0, "REVIEW REQUIRED": 0, "NOT ASSESSED": 0}
    for finding in findings:
        if (not isinstance(finding, dict)
                or not isinstance(finding.get("status"), str)
                or finding["status"] not in counts):
            raise ValueError("Each authentication finding must have a supported status.")
        counts[finding["status"]] += 1

    return {
        "analysis_type": "Offline Authentication Control Evidence Review",
        "evidence_source": evidence.get("evidence_source", "local JSON evidence"),
        "synthetic_evidence": evidence.get("synthetic", False) is True,
        "network_requests_made": False,
        "credentials_or_session_data_processed": False,
        "summary": counts,
        "findings": findings,
        "limitations": [
            "Results reflect only explicit boolean statements in the local evidence file.",
            "OBSERVED means the control is documented as present; it is not proof of implementation.",
            "Missing, null, and non-boolean values are classified as NOT ASSESSED.",
            "No live checks, credential use, cookie inspection, or session manipulation occurred.",
        ],
    }


def load_evidence(path, project_root=None):
    evidence = load_json_file(path, "Authentication evidence", project_root)
    if not isinstance(evidence, dict):
        raise JSONInputError("Authentication evidence must be a JSON object.")
    return evidence


def write_report(evidence_path=DEFAULT_EVIDENCE_FILE, report_path=DEFAULT_REPORT_FILE):
    evidence = load_evidence(evidence_path)
    findings = analyze_authentication(evidence)
    report = build_report(evidence, findings)
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE_FILE)
    parser.add_argument("--output", type=Path, default=DEFAULT_REPORT_FILE)
    args = parser.parse_args()

    try:
        report = write_report(args.evidence, args.output)
    except (JSONInputError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("ERROR: Authentication evidence or output could not be accessed.", file=sys.stderr)
        return 2
    print(f"Authentication report created: {args.output}")
    print("Findings:", report["summary"])
    print("Network requests made: NO")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
