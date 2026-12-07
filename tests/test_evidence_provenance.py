import hashlib
import json
from pathlib import Path

import pytest

from agent.evidence_provenance import validate_evidence_provenance


def write_evidence(tmp_path, payload):
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def metadata(path, **extra):
    return {"evidence_source": "Offline fixture", "evidence_file": path.name, **extra}


def test_missing_file_is_distinguished(tmp_path):
    result = validate_evidence_provenance(
        "absent.json", {"evidence_source": "fixture", "evidence_file": "absent.json"}, tmp_path
    )
    assert result["status"] == "MISSING_FILE"


def test_malformed_metadata_is_distinguished(tmp_path):
    path = write_evidence(tmp_path, {"ok": True})
    result = validate_evidence_provenance(path, {"evidence_source": "fixture"}, tmp_path)
    assert result["status"] == "INVALID_METADATA"


def test_reference_and_embedded_source_must_be_consistent(tmp_path):
    path = write_evidence(tmp_path, {"evidence_source": "Different source"})
    result = validate_evidence_provenance(path, metadata(path), tmp_path)
    assert result["status"] == "INVALID_METADATA"


def test_hash_mismatch_is_distinguished(tmp_path):
    path = write_evidence(tmp_path, {"evidence_source": "Offline fixture"})
    result = validate_evidence_provenance(path, metadata(path, sha256="0" * 64), tmp_path)
    assert result["status"] == "HASH_MISMATCH"
    assert result["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_valid_file_has_sha256_and_is_read_only(tmp_path):
    path = write_evidence(tmp_path, {"evidence_source": "Offline fixture", "value": "safe"})
    before = path.read_bytes()
    expected_hash = hashlib.sha256(before).hexdigest()
    result = validate_evidence_provenance(path, metadata(path, sha256=expected_hash), tmp_path)
    assert result["status"] == "VALID"
    assert result["sha256"] == expected_hash
    assert path.read_bytes() == before


def test_hash_and_json_validation_use_the_same_single_read(tmp_path, monkeypatch):
    read_contents = b'{"evidence_source":"Offline fixture","value":"single snapshot"}'
    path = tmp_path / "evidence.json"
    path.write_bytes(read_contents)
    opens = []
    import agent.json_input as json_input
    original_open = json_input.os.open

    def counted_open(target, *args, **kwargs):
        opens.append(target)
        return original_open(target, *args, **kwargs)

    monkeypatch.setattr(json_input.os, "open", counted_open)
    expected_hash = hashlib.sha256(read_contents).hexdigest()
    result = validate_evidence_provenance(
        path,
        metadata(path, sha256=expected_hash),
        project_root=tmp_path,
    )

    assert result["status"] == "VALID"
    assert result["sha256"] == expected_hash
    assert len(opens) == 1


def test_invalid_format_is_distinguished(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text("{broken", encoding="utf-8")
    result = validate_evidence_provenance(path, metadata(path), tmp_path)
    assert result["status"] == "INVALID_FORMAT"


def test_secret_values_are_not_returned_or_in_error_details(tmp_path):
    secrets = ("PASSWORD_SECRET", "COOKIE_SECRET", "SESSION_TOKEN_SECRET", "AUTH_HEADER_SECRET")
    path = write_evidence(tmp_path, {
        "evidence_source": "Offline fixture",
        "password": secrets[0], "cookie": secrets[1],
        "session_token": secrets[2], "authorization": secrets[3],
    })
    result = validate_evidence_provenance(path, metadata(path), tmp_path)
    rendered = json.dumps(result)
    assert result["status"] == "VALID"
    for secret in secrets:
        assert secret not in rendered


@pytest.mark.parametrize("outside_reference", ["../outside.json"])
def test_relative_traversal_is_rejected_before_open(tmp_path, monkeypatch, outside_reference):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"evidence_source":"Offline fixture"}', encoding="utf-8")
    opened = []
    import agent.json_input as json_input
    original_open = json_input.os.open

    def guarded_open(path, *args, **kwargs):
        if Path(path).resolve() == outside.resolve():
            opened.append(path)
            raise AssertionError("Rejected evidence path was opened")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(json_input.os, "open", guarded_open)
    result = validate_evidence_provenance(
        outside_reference,
        {"evidence_source": "Offline fixture", "evidence_file": outside_reference},
        root,
    )
    assert result["status"] == "INVALID_PATH"
    assert opened == []


def test_absolute_path_outside_root_is_rejected_before_open(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"evidence_source":"Offline fixture"}', encoding="utf-8")
    opened = []
    import agent.json_input as json_input
    original_open = json_input.os.open

    def guarded_open(path, *args, **kwargs):
        if Path(path).resolve() == outside.resolve():
            opened.append(path)
            raise AssertionError("Rejected evidence path was opened")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(json_input.os, "open", guarded_open)
    result = validate_evidence_provenance(
        outside,
        {"evidence_source": "Offline fixture", "evidence_file": str(outside)},
        root,
    )
    assert result["status"] == "INVALID_PATH"
    assert opened == []
    assert str(tmp_path) not in json.dumps(result)


def test_recorded_metadata_path_outside_root_is_rejected_before_open(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    inside = write_evidence(root, {"evidence_source": "Offline fixture"})
    outside = tmp_path / "outside.json"
    outside.write_text('{"evidence_source":"Offline fixture"}', encoding="utf-8")
    opened = []
    import agent.json_input as json_input
    original_open = json_input.os.open

    def guarded_open(path, *args, **kwargs):
        if Path(path).resolve() in {inside.resolve(), outside.resolve()}:
            opened.append(path)
            raise AssertionError("Rejected provenance path was opened")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(json_input.os, "open", guarded_open)
    result = validate_evidence_provenance(
        inside,
        {"evidence_source": "Offline fixture", "evidence_file": str(outside)},
        root,
    )
    assert result["status"] == "INVALID_PATH"
    assert opened == []


def test_symlink_escape_is_rejected_before_open(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"evidence_source":"Offline fixture"}', encoding="utf-8")
    link = root / "link.json"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable")
    opened = []
    import agent.json_input as json_input
    original_open = json_input.os.open

    def guarded_open(path, *args, **kwargs):
        if Path(path).resolve() == outside.resolve():
            opened.append(path)
            raise AssertionError("Escaping symlink was opened")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(json_input.os, "open", guarded_open)
    result = validate_evidence_provenance(
        "link.json", {"evidence_source": "Offline fixture", "evidence_file": "link.json"}, root
    )
    assert result["status"] == "INVALID_PATH"
    assert opened == []


@pytest.mark.parametrize("bad_path", [None, 7, object()])
def test_invalid_evidence_file_types_return_validation_status(bad_path, tmp_path):
    result = validate_evidence_provenance(
        bad_path, {"evidence_source": "Offline fixture", "evidence_file": "evidence.json"}, tmp_path
    )
    assert result["status"] == "INVALID_PATH"


def test_invalid_project_root_returns_validation_status(tmp_path):
    result = validate_evidence_provenance(
        "evidence.json",
        {"evidence_source": "Offline fixture", "evidence_file": "evidence.json"},
        project_root=None,
    )
    # None means no containment root; malformed non-None roots are rejected.
    assert result["status"] == "MISSING_FILE"
    result = validate_evidence_provenance(
        "evidence.json",
        {"evidence_source": "Offline fixture", "evidence_file": "evidence.json"},
        project_root=object(),
    )
    assert result["status"] == "INVALID_PATH"


def test_valid_project_relative_path_still_validates(tmp_path):
    path = write_evidence(tmp_path, {"evidence_source": "Offline fixture"})
    result = validate_evidence_provenance(
        "evidence.json", metadata(path), project_root=tmp_path
    )
    assert result["status"] == "VALID"
    assert result["evidence_file"] == "evidence.json"
