"""Offline validation for evidence-file provenance and integrity.

Only JSON evidence is supported. Validation is read-only, performs no network
access, and never returns evidence contents or parser error details.
"""

import hashlib
import os
from pathlib import Path

if __package__:
    from .json_input import JSONInputError, parse_json_bytes, read_json_bytes
else:  # Support direct module execution/imports.
    from json_input import JSONInputError, parse_json_bytes, read_json_bytes


def _path_input(value):
    """Return a validated Path or None for malformed path inputs."""
    if not isinstance(value, (str, os.PathLike)):
        return None
    try:
        text = os.fspath(value)
        if not isinstance(text, str) or not text.strip():
            return None
        return Path(text)
    except (TypeError, ValueError, OSError):
        return None


def _resolve_contained(path, root):
    """Resolve a path and enforce project containment, if a root is set."""
    try:
        # Reject traversal syntax even when normalization would land in-root.
        if ".." in path.parts:
            return None
        resolved = path.resolve()
        if root is not None:
            try:
                resolved.relative_to(root)
            except ValueError:
                return None
        return resolved
    except (OSError, RuntimeError, TypeError, ValueError):
        return None


def _display_reference(value, path, root):
    """Avoid leaking absolute local paths into reportable results."""
    if path is not None and root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.name or "(rejected path)"
    candidate = _path_input(value)
    if candidate is None:
        return "(invalid path)"
    if candidate.is_absolute():
        return candidate.name or "(absolute path)"
    return candidate.as_posix()


def validate_evidence_provenance(evidence_file, metadata, project_root=None):
    """Validate one local JSON evidence reference without exposing contents.

    ``metadata`` must contain ``evidence_source`` and ``evidence_file``; an
    optional ``sha256`` enables comparison with a previously recorded digest.
    When supplied, project_root confines both file references after resolution.
    """
    result = {
        "evidence_file": "(invalid path)",
        "status": "INVALID_PATH",
        "sha256": None,
        "details": [],
    }
    supplied_path = _path_input(evidence_file)
    if supplied_path is None:
        result["details"].append("Evidence file path must be a non-empty string or path-like value.")
        return result

    root = None
    if project_root is not None:
        root_input = _path_input(project_root)
        if root_input is None:
            result["evidence_file"] = _display_reference(evidence_file, None, None)
            result["details"].append("Project root must be a non-empty string or path-like value.")
            return result
        try:
            root = root_input.resolve()
        except (OSError, RuntimeError, TypeError, ValueError):
            result["evidence_file"] = _display_reference(evidence_file, None, None)
            result["details"].append("Project root could not be resolved safely.")
            return result

    # Absolute evidence paths are permitted only when contained in root.
    candidate = supplied_path if supplied_path.is_absolute() or root is None else root / supplied_path
    path = _resolve_contained(candidate, root)
    result["evidence_file"] = _display_reference(evidence_file, path, root)
    if path is None:
        result["details"].append("Evidence path is outside the project root or contains traversal or an escaping symlink.")
        return result

    if not isinstance(metadata, dict):
        result["status"] = "INVALID_METADATA"
        result["details"].append("Provenance metadata must be an object.")
        return result
    source = metadata.get("evidence_source")
    reference = metadata.get("evidence_file")
    reference_path = _path_input(reference)
    if not isinstance(source, str) or not source.strip() or reference_path is None:
        result["status"] = "INVALID_METADATA"
        result["details"].append("Required evidence_source or evidence_file metadata is missing or invalid.")
        return result
    reference_candidate = (
        reference_path if reference_path.is_absolute() or root is None
        else root / reference_path
    )
    normalized_reference = _resolve_contained(reference_candidate, root)
    if normalized_reference is None:
        result["details"].append("Recorded evidence_file is outside the project root or contains traversal or an escaping symlink.")
        return result
    if normalized_reference != path:
        result["status"] = "INVALID_METADATA"
        result["details"].append("Recorded evidence_file does not match the referenced file.")
        return result

    expected_hash = metadata.get("sha256")
    if expected_hash is not None and (
        not isinstance(expected_hash, str) or len(expected_hash) != 64
        or any(char not in "0123456789abcdefABCDEF" for char in expected_hash)
    ):
        result["status"] = "INVALID_METADATA"
        result["details"].append("Recorded SHA-256 metadata is malformed.")
        return result

    try:
        if not path.is_file():
            result["status"] = "MISSING_FILE"
            result["details"].append("Referenced evidence file does not exist or is not a regular file.")
            return result
        if path.suffix.lower() != ".json":
            result["status"] = "INVALID_FORMAT"
            result["details"].append("Evidence file format is not supported; expected JSON.")
            return result
        contents = read_json_bytes(path, "Evidence file", project_root=root)
        result["sha256"] = hashlib.sha256(contents).hexdigest()
        document = parse_json_bytes(contents, "Evidence file")
    except JSONInputError as error:
        if "maximum JSON input size" in str(error):
            result["status"] = "TOO_LARGE"
            result["details"].append("Evidence file exceeds the 5 MiB JSON input limit.")
            return result
        if "outside the allowed project root" in str(error):
            result["status"] = "INVALID_PATH"
            result["details"].append("Evidence file changed to a path outside the project root.")
            return result
        result["status"] = "INVALID_FORMAT"
        result["details"].append("Evidence file is unreadable or malformed JSON.")
        return result
    except (OSError, RuntimeError):
        result["status"] = "INVALID_FORMAT"
        result["details"].append("Evidence file is unreadable or malformed JSON.")
        return result

    if not isinstance(document, dict):
        result["status"] = "INVALID_FORMAT"
        result["details"].append("JSON evidence must contain an object.")
        return result
    embedded_source = document.get("evidence_source")
    if embedded_source is not None and embedded_source != source:
        result["status"] = "INVALID_METADATA"
        result["details"].append("Recorded evidence_source does not match the source embedded in the evidence file.")
        return result
    if expected_hash and result["sha256"].lower() != expected_hash.lower():
        result["status"] = "HASH_MISMATCH"
        result["details"].append("Computed SHA-256 does not match the recorded digest.")
        return result
    result["status"] = "VALID"
    result["details"].append("Local JSON evidence is readable and provenance metadata is consistent.")
    if embedded_source is None:
        result["details"].append("Evidence file has no embedded evidence_source field; source consistency could not be independently compared.")
    return result
