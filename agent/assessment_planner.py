"""Build an offline verification plan from saved CyberAI evidence.

This module reads local JSON and calls deterministic analyzer functions only.
It contains no network client or live-testing implementation.
"""

import json
from pathlib import Path

if __package__:
    from .auth_analyzer import analyze_authentication
    from .cookie_analyzer import analyze_cookies
    from .header_analyzer import analyze_headers
else:  # Support `python agent/assessment_planner.py`.
    from auth_analyzer import analyze_authentication
    from cookie_analyzer import analyze_cookies
    from header_analyzer import analyze_headers


BASE_DIR = Path(__file__).resolve().parent.parent
PACO_EVIDENCE_FILE = BASE_DIR / "evidence" / "paco_login_headers.json"
SYNTHETIC_AUTH_EVIDENCE_FILE = BASE_DIR / "evidence" / "authentication_sample.json"
PLAN_FILE = BASE_DIR / "reports" / "assessment_plan.json"

HEADER_CONTEXT = {
    "strict-transport-security": (
        "Review the full saved response context and authorized deployment policy; the current file does not establish whether equivalent HSTS behavior is configured elsewhere."
    ),
    "content-security-policy": (
        "Review a complete response capture and the authorized content-security policy/configuration; the saved response alone cannot establish whether another layer supplies a policy."
    ),
    "csp-frame-ancestors": (
        "Review the effective CSP and any X-Frame-Options policy in authorized configuration documentation; the current capture does not establish all framing controls."
    ),
    "x-content-type-options": (
        "Review the complete saved response and authorized response-header configuration for this route and any applicable upstream policy."
    ),
    "referrer-policy": (
        "Review the complete saved response and authorized referrer-policy configuration for this route."
    ),
    "permissions-policy": (
        "Review the complete saved response and authorized permissions-policy configuration for this route."
    ),
    "x-frame-options": (
        "Review the complete saved response and authorized framing policy, including CSP frame-ancestors where configured."
    ),
}

AUTH_CONTEXT = {
    "mfa_available": "PACO-specific MFA requirements, identity-provider configuration, or approved architecture evidence.",
    "mfa_required_for_staff": "PACO-specific staff MFA policy and authoritative identity-provider configuration.",
    "login_rate_limiting_documented": "PACO-specific rate-limit policy and configuration documentation; synthetic assertions do not establish implementation.",
    "account_lockout_policy_documented": "PACO-specific lockout policy and configuration documentation.",
    "session_timeout_documented": "PACO-specific session timeout policy and application configuration documentation.",
    "logout_invalidation_documented": "PACO-specific logout/session invalidation design or approved implementation documentation.",
    "password_reset_identity_verification_documented": "PACO-specific password recovery design and identity-verification policy documentation.",
}


def _verification_status(item):
    """Keep an existing verification status; otherwise retain unknown status."""
    return item.get("verification_status", "NOT ASSESSED")


def _plan_item(check, analyzer_status, evidence, missing, why, steps,
               verification_status="NOT ASSESSED", source_checks=None):
    return {
        "check": check,
        "analyzer_status": analyzer_status,
        "verification_status": verification_status,
        "needs_more_evidence": verification_status == "NOT ASSESSED",
        "observed_evidence": evidence,
        "missing_evidence": missing,
        "why_verification_is_incomplete": why,
        "safe_verification_steps": steps,
        "source_analyzer_checks": source_checks or [],
    }


def _paco_header_plan(evidence):
    results = analyze_headers(evidence)
    plans = []
    emitted = set()
    for item in results:
        name = item["header"]
        emitted.add(name)
        present = item["status"] == "PRESENT"
        if name == "csp-frame-ancestors" and item["status"] == "NOT DETECTED":
            observed = "CSP value is recorded, but frame-ancestors was not detected in it."
        else:
            observed = (
                "Header recorded in the saved response evidence."
                if present else
                "Header was not present in the saved response evidence."
            )
        plans.append(_plan_item(
            check=name,
            analyzer_status=item["status"],
            evidence=observed,
            missing=HEADER_CONTEXT.get(
                name,
                "A complete, timestamped response capture and authorized configuration documentation.",
            ),
            why=(
                "One saved unauthenticated response does not independently validate policy correctness or equivalent controls."
                if present else
                "The saved file captures one response only and does not establish whether other responses or configuration layers provide the control."
            ),
            steps=[
                "Review the existing local evidence file and its capture scope without contacting the site.",
                "Compare with authorized deployment or response-header documentation.",
                "If evidence is later collected, obtain explicit human approval and a defined scope before any live request; this planner will not perform it.",
            ],
            verification_status=_verification_status(item),
        ))

    # The existing analyzer only emits this check when CSP is present.
    if "csp-frame-ancestors" not in emitted:
        plans.append(_plan_item(
            check="csp-frame-ancestors",
            analyzer_status="NOT EMITTED (no CSP value recorded)",
            evidence="No CSP value was recorded, so the analyzer could not inspect frame-ancestors.",
            missing=HEADER_CONTEXT["csp-frame-ancestors"],
            why="The existing header analyzer conditionally checks frame-ancestors only when a CSP value is present.",
            steps=[
                "Review the local saved response evidence for CSP.",
                "Consult authorized configuration documentation for CSP frame-ancestors and X-Frame-Options.",
            ],
        ))
    return plans


def _paco_cookie_plan(evidence):
    cookies = analyze_cookies(evidence.get("cookies", []))
    plans = []
    for index, cookie in enumerate(cookies, start=1):
        check_map = {check["issue"]: check for check in cookie["checks"]}
        attributes = (
            ("Secure", cookie.get("secure"), "Secure attribute not detected"),
            ("HttpOnly", cookie.get("httponly"), "HttpOnly attribute not detected"),
            ("SameSite", cookie.get("samesite"), "SameSite attribute not detected"),
        )
        for attribute, value, issue in attributes:
            source_check = check_map.get(issue)
            if source_check:
                analyzer_status = source_check["severity"]
                source_checks = [source_check["note"]]
            else:
                analyzer_status = "NO REVIEW ITEM"
                source_checks = []

            if value is None or value == "":
                observed = f"Cookie {index}: {attribute} metadata was not explicitly recorded."
                missing = f"Sanitized {attribute} attribute metadata and the cookie's documented purpose/policy."
                why = "The saved evidence does not specify this attribute, so its state cannot be verified."
            else:
                observed_value = "true" if value is True else "false" if value is False else "present"
                observed = f"Cookie {index}: {attribute} metadata is recorded as {observed_value}."
                missing = f"Independent sanitized attribute evidence and documented cookie purpose/policy for {attribute}."
                why = "The attribute is recorded in one saved response, but it has not been independently verified against policy or application requirements."

            plans.append(_plan_item(
                check=f"cookie_{index}.{attribute.lower()}",
                analyzer_status=analyzer_status,
                evidence=observed,
                missing=missing,
                why=why,
                steps=[
                    f"Review only the saved {attribute} metadata in the local evidence file.",
                    "Compare the sanitized attribute and documented cookie purpose with approved application policy.",
                    "Do not display, copy, or inspect cookie values.",
                ],
                source_checks=source_checks,
            ))
    return plans


def _authentication_plan(evidence, *, synthetic):
    findings = analyze_authentication(evidence)
    plans = []
    for item in findings:
        control = item["control"]
        if synthetic:
            observed = f"Synthetic fixture analyzer status: {item['status']}."
            missing = AUTH_CONTEXT[control]
            why = "Synthetic fixture assertions do not describe or verify PACO behavior."
            steps = [
                "Keep this fixture result separate from actual PACO evidence.",
                "For an actual assessment, review authorized PACO policy, architecture, and configuration documents for this control.",
            ]
        else:
            observed = "No PACO-specific authentication evidence is supplied to this analyzer."
            missing = AUTH_CONTEXT[control]
            why = "No actual PACO authentication-flow or authoritative configuration evidence is present in the local evidence set."
            steps = [
                "Review authorized PACO security policy, architecture, and configuration documents for this control.",
                "Do not submit credentials or interact with accounts as part of this offline plan.",
            ]

        plans.append(_plan_item(
            check=control,
            analyzer_status=item["status"],
            evidence=observed,
            missing=missing,
            why=why,
            steps=steps,
            verification_status=_verification_status(item),
        ))
    return plans


def build_plan(paco_evidence, synthetic_authentication_evidence,
               paco_evidence_file="evidence/paco_login_headers.json",
               synthetic_evidence_file="evidence/authentication_sample.json"):
    """Build a plan from sanitized local evidence without copying raw inputs."""
    if not isinstance(paco_evidence, dict):
        raise ValueError("PACO evidence must be a JSON object.")
    if not isinstance(synthetic_authentication_evidence, dict):
        raise ValueError("Authentication evidence must be a JSON object.")
    if synthetic_authentication_evidence.get("synthetic") is not True:
        raise ValueError("Authentication evidence must be explicitly marked synthetic.")

    actual_auth_empty_evidence = {"controls": {}}
    actual_checks = (
        _paco_header_plan(paco_evidence)
        + _paco_cookie_plan(paco_evidence)
        + _authentication_plan(actual_auth_empty_evidence, synthetic=False)
    )
    synthetic_checks = _authentication_plan(
        synthetic_authentication_evidence, synthetic=True
    )

    return {
        "plan_type": "Offline Assessment Plan",
        "execution_policy": {
            "plan_only": True,
            "network_requests_enabled": False,
            "live_testing_functionality": "NOT IMPLEMENTED",
            "live_testing_performed": False,
            "human_approval_required_before_any_live_testing": True,
            "approval_status": "NOT REQUESTED",
        },
        "sections": {
            "actual_paco_evidence": {
                "evidence_file": str(paco_evidence_file),
                "synthetic": False,
                "checks_needing_more_evidence": actual_checks,
            },
            "synthetic_authentication_evidence": {
                "evidence_file": str(synthetic_evidence_file),
                "synthetic": True,
                "applies_to_actual_paco": False,
                "checks_needing_more_evidence": synthetic_checks,
            },
        },
        "limitations": [
            "This artifact is a plan only; it performs no checks against a live system.",
            "Actual PACO and synthetic authentication evidence are kept in separate sections.",
            "Analyzer statuses are retained; verification status defaults to NOT ASSESSED when no source status exists.",
            "Cookie values, credentials, authorization data, and arbitrary input fields are not copied into the plan.",
        ],
    }


def load_json(path):
    with Path(path).open("r", encoding="utf-8") as evidence_file:
        return json.load(evidence_file)


def write_plan(paco_path=PACO_EVIDENCE_FILE,
               synthetic_auth_path=SYNTHETIC_AUTH_EVIDENCE_FILE,
               output_path=PLAN_FILE):
    paco_evidence = load_json(paco_path)
    synthetic_evidence = load_json(synthetic_auth_path)
    plan = build_plan(
        paco_evidence,
        synthetic_evidence,
        paco_evidence_file=Path(paco_path).relative_to(BASE_DIR).as_posix(),
        synthetic_evidence_file=Path(synthetic_auth_path).relative_to(BASE_DIR).as_posix(),
    )
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return plan


if __name__ == "__main__":
    result = write_plan()
    print(f"Offline assessment plan created: {PLAN_FILE}")
    print("Network requests enabled: NO")
    print("Live testing performed: NO")
