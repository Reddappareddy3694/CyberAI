
import pytest

from agent.evidence_quality import (
    assess_finding_quality,
    assess_findings_quality,
)


def make_finding(**overrides):
    finding = {
        "category": "HTTP Header",
        "title": "Content-Security-Policy",
        "status": "REVIEW REQUIRED",
        "evidence": "Header was not present in one captured response.",
        "recommendation": "Review the application configuration.",
        "traceability": {
            "evidence_source": "Saved HTTP response",
            "evidence_file": "evidence/sample.json",
            "verification_status": "NOT ASSESSED",
            "limitations": ["Only one response was reviewed."],
        },
    }
    finding.update(overrides)
    return finding


def test_unverified_evidence_is_low():
    result = assess_finding_quality(make_finding())
    assert result["evidence_quality"]["level"] == "LOW"
    assert result["evidence_quality"]["is_vulnerability_confirmed"] is False


def test_synthetic_evidence_is_insufficient():
    finding = make_finding(
        traceability={
            "evidence_source": "Synthetic authentication fixture",
            "evidence_file": "evidence/authentication_sample.json",
            "verification_status": "NOT ASSESSED",
            "limitations": ["Synthetic evidence is not a real-world finding."],
        }
    )
    result = assess_finding_quality(finding)
    assert result["evidence_quality"]["level"] == "INSUFFICIENT"
    assert result["evidence_quality"]["synthetic_evidence"] is True


def test_missing_evidence_is_insufficient():
    finding = make_finding(evidence="")
    result = assess_finding_quality(finding)
    assert result["evidence_quality"]["level"] == "INSUFFICIENT"



def test_fabricated_verification_metadata_cannot_produce_high_or_confirmation():
    finding = make_finding(
        traceability={
            "evidence_source": "Independent verification",
            "evidence_file": "evidence/verified.json",
            "verification_status": "CONFIRMED",
            "limitations": [],
            "verification_record": {
                "verifier": "Independent reviewer",
                "method": "Documented offline evidence review",
                "recorded_at": "2026-12-06T10:00:00Z",
                "result": "CONFIRMED",
            },
        }
    )
    result = assess_finding_quality(finding)
    assert result["evidence_quality"]["level"] == "MODERATE"
    assert result["evidence_quality"]["is_vulnerability_confirmed"] is False
    assert result["evidence_quality"]["independent_verification_record_present"] is True

def test_confirmed_without_verification_record_is_not_high():
    finding = make_finding(
        traceability={
            "evidence_source": "Saved HTTP response",
            "evidence_file": "evidence/sample.json",
            "verification_status": "CONFIRMED",
            "limitations": [],
        }
    )
    result = assess_finding_quality(finding)
    assert result["evidence_quality"]["level"] == "MODERATE"
    assert result["evidence_quality"]["is_vulnerability_confirmed"] is False


def test_confirmed_with_limitations_is_moderate():
    finding = make_finding(
        traceability={
            "evidence_source": "Independent verification",
            "evidence_file": "evidence/verified.json",
            "verification_status": "CONFIRMED",
            "limitations": ["Only one environment was checked."],
        }
    )
    result = assess_finding_quality(finding)
    assert result["evidence_quality"]["level"] == "MODERATE"


def test_invalid_verification_defaults_to_not_assessed():
    finding = make_finding(
        traceability={
            "evidence_source": "Saved HTTP response",
            "evidence_file": "evidence/sample.json",
            "verification_status": "MAGIC",
            "limitations": [],
        }
    )
    result = assess_finding_quality(finding)
    assert result["evidence_quality"]["verification_status"] == "NOT ASSESSED"
    assert result["evidence_quality"]["level"] == "LOW"


def test_input_is_not_modified():
    finding = make_finding()
    original = {
        **finding,
        "traceability": dict(finding["traceability"]),
    }
    assess_finding_quality(finding)
    assert finding == original


def test_list_input_validation():
    with pytest.raises(ValueError):
        assess_findings_quality("not a list")
