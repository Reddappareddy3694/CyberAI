"""Bounded, offline JSON input helpers shared by CyberAI.

Each JSON input file is limited to 5 MiB (5 * 1024 * 1024 bytes).
"""

from datetime import datetime
import json
import os
from pathlib import Path
import stat


MAX_JSON_BYTES = 5 * 1024 * 1024


class JSONInputError(ValueError):
    """A safe, user-facing JSON input error without parser or path details."""


def _same_file(left, right):
    """Compare file identity across a path stat and an opened descriptor."""
    # Some platforms/filesystems report no useful inode. Fall back to stable
    # metadata so a valid file is not rejected solely for that limitation.
    if left.st_ino and right.st_ino:
        return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)
    return (left.st_dev, left.st_size, left.st_mtime_ns) == (
        right.st_dev, right.st_size, right.st_mtime_ns
    )


def _resolve_input(path, label, project_root):
    try:
        candidate = Path(path)
    except FileNotFoundError:
        raise JSONInputError(f"{label} file is missing.") from None
    except (OSError, TypeError, ValueError):
        raise JSONInputError(f"{label} file path is invalid or inaccessible.") from None

    root = None
    try:
        if project_root is not None:
            root = Path(project_root).resolve(strict=True)
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        raise JSONInputError(f"{label} file is missing.") from None
    except (OSError, RuntimeError, TypeError, ValueError):
        raise JSONInputError(f"{label} path is invalid or inaccessible.") from None
    if root is not None:
        try:
            resolved.relative_to(root)
        except ValueError:
            raise JSONInputError(f"{label} path is outside the allowed project root.") from None
    return resolved, root


def read_json_bytes(path, label="JSON input", project_root=None):
    """Read bounded bytes and optionally confine the resolved path to a project."""
    resolved, root = _resolve_input(path, label, project_root)
    try:
        metadata = resolved.stat()
    except (OSError, RuntimeError, ValueError):
        raise JSONInputError(f"{label} file is inaccessible.") from None

    size = metadata.st_size
    if size > MAX_JSON_BYTES:
        raise JSONInputError(
            f"{label} exceeds the maximum JSON input size of 5 MiB."
        )
    if not stat.S_ISREG(metadata.st_mode):
        raise JSONInputError(f"{label} must be a regular local file.")

    # Re-resolve before opening, then verify the descriptor identity after open.
    # O_NOFOLLOW protects the final path component where the platform supports it.
    try:
        confirmed = resolved.resolve(strict=True)
        if root is not None:
            confirmed.relative_to(root)
        if confirmed != resolved:
            raise JSONInputError(f"{label} path changed during validation.")
        confirmed_metadata = confirmed.stat()
        if not _same_file(metadata, confirmed_metadata):
            raise JSONInputError(f"{label} file changed during validation.")
    except JSONInputError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise JSONInputError(f"{label} path changed during validation.") from None

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if os.name == "posix":
        flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(os.fspath(confirmed), flags)
    except OSError:
        raise JSONInputError(f"{label} file could not be read.") from None

    try:
        opened_metadata = os.fstat(descriptor)
        if not stat.S_ISREG(opened_metadata.st_mode) or not _same_file(metadata, opened_metadata):
            raise JSONInputError(f"{label} file changed during validation.")
        if root is not None:
            final_path = confirmed.resolve(strict=True)
            final_path.relative_to(root)
            final_metadata = final_path.stat()
            if not _same_file(opened_metadata, final_metadata):
                raise JSONInputError(f"{label} path changed during validation.")

        chunks = []
        remaining = MAX_JSON_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        contents = b"".join(chunks)
    except JSONInputError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise JSONInputError(f"{label} file could not be read safely.") from None
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass

    if len(contents) > MAX_JSON_BYTES:
        raise JSONInputError(f"{label} exceeds the maximum JSON input size of 5 MiB.")
    return contents


def parse_json_bytes(contents, label="JSON input"):
    """Decode strict UTF-8 JSON and normalize parser failures safely."""
    try:
        if len(contents) > MAX_JSON_BYTES:
            raise JSONInputError(
                f"{label} exceeds the maximum JSON input size of 5 MiB."
            )
    except TypeError:
        raise JSONInputError(f"{label} must be supplied as bounded bytes.") from None
    try:
        decoded = contents.decode("utf-8")
    except (AttributeError, UnicodeDecodeError):
        raise JSONInputError(f"{label} is not valid UTF-8 text.") from None

    def reject_nonstandard_constant(_value):
        raise ValueError("Non-standard JSON constant")

    try:
        return json.loads(decoded, parse_constant=reject_nonstandard_constant)
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise JSONInputError(
            f"{label} contains malformed JSON or exceeds the supported nesting depth."
        ) from None


def load_json_file(path, label="JSON input", project_root=None):
    """Read and parse a bounded local JSON file."""
    return parse_json_bytes(read_json_bytes(path, label, project_root), label)


def valid_text(value):
    """Return whether a string can be safely encoded as UTF-8."""
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return False
    return True


def valid_timestamp(value):
    """Recognize ISO 8601 timestamps accepted by the report metadata schema."""
    if not valid_text(value) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True
