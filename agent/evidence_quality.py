
"""Deterministic, offline evidence-quality assessment.

Verification records are user-supplied metadata and are not authenticated by
this engine. The engine never confirms a vulnerability or awards HIGH.
"""

from copy import deepcopy


VALID_VERIFICATION = {
    "CONFIRMED",
    "LIKELY",
    "SUSPECTED",
    "NOT ASSESSED",
}

LEVELS = {
    "HIGH": "Complete evidence with an explicit independent verification record.",
    "MODERATE": "Relevant evidence with some limitations.",
    "LOW": "Partial or indirect evidence.",
    "INSUFFICIENT": "Missing, synthetic-only, or unusable evidence.",
}


def valid_verification_record(record):
    """Validate the minimum metadata required for independent verification."""
    if not isinstance(record, dict):
        return False

    required = ("verifier", "method", "recorded_at", "result")

    if not all(
        isinstance(record.get(field), str) and record[field].strip()
        for field in required
    ):
        return False

    return record["result"].strip().upper() == "CONFIRMED"


def assess_finding_quality(finding):
    """Return a quality assessment without modifying the input."""
    if not isinstance(finding, dict):
        raise ValueError("Finding must be a dictionary.")

    result = deepcopy(finding)
    trace = finding.get("traceability")

    if not isinstance(trace, dict):
        trace = {}

    limitations = trace.get("limitations", [])
    if not isinstance(limitations, list):
        limitations = ["Limitations metadata is invalid."]

    source = trace.get("evidence_source", "")
    synthetic = (
        "synthetic" in str(source).lower()
        or any("synthetic" in str(item).lower() for item in limitations)
    )

    evidence = finding.get("evidence")
    has_evidence = isinstance(evidence, str) and bool(evidence.strip())

    has_source = isinstance(source, str) and bool(str(source).strip())

    evidence_file = trace.get("evidence_file")
    has_file = isinstance(evidence_file, str) and bool(
        str(evidence_file).strip()
    )

    verification = trace.get("verification_status", "NOT ASSESSED")
    if not isinstance(verification, str) or verification not in VALID_VERIFICATION:
        verification = "NOT ASSESSED"

    verification_record = trace.get("verification_record")
    # This is only a record-presence indicator. The record is not proof that
    # the named verifier, method, timestamp, or result is authentic.
    verification_record_present = valid_verification_record(verification_record)

    reasons = []

    if synthetic:
        level = "INSUFFICIENT"
        reasons.append(
            "Synthetic evidence cannot establish a real-world security condition."
        )
    elif not has_evidence or not has_source or not has_file:
        level = "INSUFFICIENT"
        reasons.append(
            "Evidence text, source, or evidence-file provenance is missing."
        )
    elif verification_record_present:
        level = "MODERATE"
        reasons.append(
            "A user-supplied verification record is present, but its authenticity cannot be established offline."
        )
    elif verification in {"LIKELY", "CONFIRMED"}:
        level = "MODERATE"
        reasons.append(
            "Verification status is asserted but lacks an independent verification record."
        )
    elif verification == "SUSPECTED":
        level = "LOW"
        reasons.append("Evidence remains suspected and is not independently verified.")
    else:
        level = "LOW"
        reasons.append("Independent verification has not been established.")

    if limitations:
        reasons.append(f"{len(limitations)} documented limitation(s) apply.")

    result["evidence_quality"] = {
        "level": level,
        "description": LEVELS[level],
        "reasons": reasons,
        "verification_status": verification,
        "synthetic_evidence": synthetic,
        "independent_verification_record_present": verification_record_present,
        "is_vulnerability_confirmed": False,
    }

    return result


def assess_findings_quality(findings):
    """Assess multiple findings without modifying the input."""
    if not isinstance(findings, list):
        raise ValueError("Findings must be a list.")

    return [assess_finding_quality(item) for item in findings]
