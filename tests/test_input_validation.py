from pathlib import Path

import pytest

from agent.auth_analyzer import analyze_authentication, load_evidence as load_auth_evidence
from agent.cookie_analyzer import analyze_cookies
from agent.evidence_provenance import validate_evidence_provenance
from agent.evidence_quality import assess_finding_quality
from agent.json_input import (
    JSONInputError,
    MAX_JSON_BYTES,
    load_json_file,
    parse_json_bytes,
)
from agent.report_generator import (
    load_evidence,
    load_paco_header_report,
    main,
    validate_evidence,
    validate_header_report,
)


def test_report_and_auth_loaders_reject_non_object_json(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(JSONInputError, match="JSON object"):
        load_evidence(path)
    with pytest.raises(JSONInputError, match="JSON object"):
        load_auth_evidence(path)
    with pytest.raises(JSONInputError, match="JSON object"):
        load_paco_header_report(path)


def test_authentication_shape_and_synthetic_marker_are_validated():
    with pytest.raises(ValueError, match="JSON object"):
        analyze_authentication([])
    with pytest.raises(ValueError, match="controls.*JSON object"):
        analyze_authentication({"controls": []})
    with pytest.raises(ValueError, match="synthetic.*boolean"):
        analyze_authentication({"synthetic": "true", "controls": {}})
    findings = analyze_authentication({"synthetic": True, "controls": {"mfa_available": "false"}})
    assert next(item for item in findings if item["control"] == "mfa_available")["status"] == "NOT ASSESSED"


@pytest.mark.parametrize("cookies", [None, {}, [None], ["cookie"], [{}], [{"name": 7}], [{"name": "session", "secure": "false"}], [{"name": "session", "httponly": 0}], [{"name": "session", "samesite": 3}]])
def test_cookie_schema_rejects_malformed_shapes_and_attribute_types(cookies):
    with pytest.raises(ValueError):
        analyze_cookies(cookies)


def test_missing_cookie_attributes_remain_unknown():
    result = analyze_cookies([{"name": "synthetic_cookie"}])[0]
    assert result["secure"] is None
    assert result["httponly"] is None
    assert result["samesite"] is None
    assert result["checks"] == []


@pytest.mark.parametrize("headers", [None, [], {7: "value"}, {"Bad Header": "value"}, {"X-Test": 42}, {"X-Test": "line1\nline2"}])
def test_header_mapping_and_values_are_validated(headers):
    with pytest.raises(ValueError):
        validate_evidence({"headers": headers})


@pytest.mark.parametrize("report", [
    None,
    [],
    {"findings": []},
    {"target": "https://synthetic.example", "findings": [None]},
    {"target": "https://synthetic.example", "findings": [{"header": "x-test"}]},
    {"target": "https://synthetic.example", "findings": [{"header": "x-test", "status": "MAGIC", "note": "n"}]},
])
def test_header_report_shape_is_validated(report):
    evidence = {"url": "https://synthetic.example", "headers": {}}
    with pytest.raises(ValueError):
        validate_header_report(report, evidence)


def test_evidence_quality_rejects_invalid_limitations_and_trace_types():
    finding = {
        "evidence": "fixture observation",
        "traceability": {"limitations": ["valid", 3]},
    }
    with pytest.raises(ValueError, match="limitation"):
        assess_finding_quality(finding)
    with pytest.raises(ValueError, match="traceability"):
        assess_finding_quality({"evidence": "fixture", "traceability": []})
    with pytest.raises(ValueError, match="limitation"):
        assess_finding_quality({"evidence": "fixture", "traceability": {"limitations": [""]}})


def test_timestamp_and_http_status_fields_reject_malformed_values():
    with pytest.raises(ValueError, match="collected_at.*ISO 8601"):
        validate_evidence({"collected_at": "SENSITIVE_NOT_A_TIMESTAMP"})
    with pytest.raises(ValueError, match="status_code"):
        validate_evidence({"status_code": "200 OK"})


def test_json_input_limit_is_checked_before_bounded_read(tmp_path, monkeypatch):
    path = tmp_path / "large.json"
    path.write_bytes(b" " * (MAX_JSON_BYTES + 1))
    opened = []
    import agent.json_input as json_input
    original_open = json_input.os.open

    def guarded_open(target, *args, **kwargs):
        if Path(target) == path:
            opened.append(target)
            raise AssertionError("Oversized input was opened")
        return original_open(target, *args, **kwargs)

    monkeypatch.setattr(json_input.os, "open", guarded_open)
    with pytest.raises(JSONInputError, match="5 MiB"):
        load_evidence(path)
    assert opened == []
    result = validate_evidence_provenance(
        path, {"evidence_source": "Synthetic", "evidence_file": path.name}, tmp_path
    )
    assert result["status"] == "TOO_LARGE"
    assert result["sha256"] is None


def test_project_root_accepts_internal_json_and_rejects_outside_symlink(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    internal = root / "internal.json"
    internal.write_text('{"fixture":true}', encoding="utf-8")
    assert load_json_file(internal, project_root=root) == {"fixture": True}

    outside = tmp_path / "outside.json"
    outside.write_text('{"fixture":"outside"}', encoding="utf-8")
    link = root / "outside-link.json"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable")
    with pytest.raises(JSONInputError, match="outside the allowed project root") as error:
        load_json_file(link, project_root=root)
    assert str(tmp_path) not in str(error.value)


def test_json_parser_handles_excessive_nesting_and_invalid_encoding(tmp_path):
    with pytest.raises(JSONInputError, match="nesting depth"):
        parse_json_bytes(("[" * 10000 + "0" + "]" * 10000).encode())
    with pytest.raises(JSONInputError, match="UTF-8"):
        parse_json_bytes(b'{"fixture":"\xff"}')

    bad_encoding = tmp_path / "bad-encoding.json"
    bad_encoding.write_bytes(b'{"fixture":"\xff"}')
    result = validate_evidence_provenance(
        bad_encoding,
        {"evidence_source": "Synthetic", "evidence_file": bad_encoding.name},
        tmp_path,
    )
    assert result["status"] == "INVALID_FORMAT"


def test_cli_input_errors_are_concise_and_do_not_emit_tracebacks(tmp_path, capsys):
    invalid = tmp_path / "synthetic-invalid.json"
    invalid.write_text("{malformed", encoding="utf-8")
    result = main(invalid, tmp_path / "auth.json", tmp_path / "headers.json", tmp_path / "out.html")
    captured = capsys.readouterr()
    assert result == 2
    assert "ERROR:" in captured.err
    assert "Traceback" not in captured.err
    assert str(tmp_path) not in captured.err
