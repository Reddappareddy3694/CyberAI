
"""Deterministic, offline evidence-quality assessment.

Verification records are user-supplied metadata and are not authenticated by
this engine. The engine never confirms a vulnerability or awards HIGH.
"""

from copy import deepcopy

if __package__:
    from .json_input import valid_text, valid_timestamp
else:  # Support direct module imports.
    from json_input import valid_text, valid_timestamp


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
        valid_text(record.get(field)) and record[field].strip()
        for field in required
    ):
        return False

    return record["result"].strip().upper() == "CONFIRMED"


def assess_finding_quality(finding):
    """Return a quality assessment without modifying the input."""
    if not isinstance(finding, dict):
        raise ValueError("Finding must be a dictionary.")

    evidence = finding.get("evidence")
    if evidence is not None and not valid_text(evidence):
        raise ValueError("Finding field 'evidence' must be text or null.")

    result = deepcopy(finding)
    trace = finding.get("traceability")

    if trace is None:
        trace = {}
    elif not isinstance(trace, dict):
        raise ValueError("Finding field 'traceability' must be an object or null.")

    for field in ("evidence_source", "evidence_file", "assessment_scope"):
        value = trace.get(field)
        if value is not None and not valid_text(value):
            raise ValueError(f"Traceability field '{field}' must be text or null.")
    timestamp = trace.get("collection_timestamp")
    if timestamp is not None and not valid_timestamp(timestamp):
        raise ValueError("Traceability field 'collection_timestamp' must be an ISO 8601 timestamp or null.")

    limitations = trace.get("limitations", [])
    if not isinstance(limitations, list):
        raise ValueError("Traceability field 'limitations' must be a list.")
    if any(not valid_text(item) or not item.strip() for item in limitations):
        raise ValueError("Each traceability limitation must be non-empty valid UTF-8 text.")

    source = trace.get("evidence_source", "")
    synthetic = (
        "synthetic" in (source or "").lower()
        or any("synthetic" in item.lower() for item in limitations)
    )

    has_evidence = isinstance(evidence, str) and bool(evidence.strip())

    has_source = isinstance(source, str) and bool(str(source).strip())

    evidence_file = trace.get("evidence_file")
    has_file = isinstance(evidence_file, str) and bool(
        str(evidence_file).strip()
    )

    verification = trace.get("verification_status", "NOT ASSESSED")
    if verification is not None and not valid_text(verification):
        raise ValueError("Traceability field 'verification_status' must be text or null.")
    if not isinstance(verification, str) or verification not in VALID_VERIFICATION:
        verification = "NOT ASSESSED"

    verification_record = trace.get("verification_record")
    if verification_record is not None:
        if not isinstance(verification_record, dict):
            raise ValueError("Traceability field 'verification_record' must be an object or null.")
        for field in ("verifier", "method", "recorded_at", "result"):
            value = verification_record.get(field)
            if value is not None and not valid_text(value):
                raise ValueError(f"Verification record field '{field}' must be text.")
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
