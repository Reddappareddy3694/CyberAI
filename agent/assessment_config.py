"""Strict, offline configuration loading for CyberAI assessments."""

if __package__:
    from .json_input import JSONInputError, load_json_file, valid_text
else:  # Support direct script execution.
    from json_input import JSONInputError, load_json_file, valid_text


SCHEMA_VERSION = 1
ANALYZERS = ("headers", "cookies", "authentication")
DEFAULT_CONFIG = {
    "schema_version": SCHEMA_VERSION,
    "scope": {},
    "analyzers": {name: True for name in ANALYZERS},
    "report": {
        "include_assessment_scope": False,
        "include_empty_sections": True,
    },
}
ASSESSMENT_PROFILES = {
    "basic": {
        "headers": True,
        "cookies": True,
        "authentication": False,
    },
    "web-security": {
        "headers": True,
        "cookies": True,
        "authentication": True,
    },
    "authentication-focused": {
        "headers": False,
        "cookies": False,
        "authentication": True,
    },
}


def _object(value, setting):
    if not isinstance(value, dict):
        raise ValueError(f"Configuration '{setting}' must be an object.")
    return value


def _unknown_keys(value, allowed, setting):
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise ValueError(
            f"Configuration '{setting}.{unknown[0]}' is unsupported."
        )


def _text(value, setting):
    if not valid_text(value) or not value.strip():
        raise ValueError(f"Configuration '{setting}' must be non-empty text.")
    return value.strip()


def _text_list(value, setting):
    if not isinstance(value, list):
        raise ValueError(f"Configuration '{setting}' must be a list of text.")
    return [_text(item, f"{setting}[{index}]") for index, item in enumerate(value)]


def validate_config(document):
    """Validate a config object and return a fully populated independent copy."""
    root = _object(document, "root")
    _unknown_keys(root, ("schema_version", "scope", "analyzers", "report"), "root")
    version = root.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        raise ValueError(
            f"Configuration 'schema_version' must be the supported integer {SCHEMA_VERSION}."
        )

    result = {
        "schema_version": SCHEMA_VERSION,
        "scope": {},
        "analyzers": dict(DEFAULT_CONFIG["analyzers"]),
        "report": dict(DEFAULT_CONFIG["report"]),
    }

    scope = _object(root.get("scope", {}), "scope")
    _unknown_keys(scope, ("assessment_name", "description", "in_scope", "out_of_scope"), "scope")
    for key in ("assessment_name", "description"):
        if key in scope:
            result["scope"][key] = _text(scope[key], f"scope.{key}")
    for key in ("in_scope", "out_of_scope"):
        if key in scope:
            result["scope"][key] = _text_list(scope[key], f"scope.{key}")

    analyzers = _object(root.get("analyzers", {}), "analyzers")
    _unknown_keys(analyzers, ANALYZERS, "analyzers")
    for name, enabled in analyzers.items():
        if type(enabled) is not bool:
            raise ValueError(f"Configuration 'analyzers.{name}' must be a boolean.")
        result["analyzers"][name] = enabled

    report = _object(root.get("report", {}), "report")
    _unknown_keys(report, DEFAULT_CONFIG["report"], "report")
    for name, value in report.items():
        if type(value) is not bool:
            raise ValueError(f"Configuration 'report.{name}' must be a boolean.")
        result["report"][name] = value
    return result


def resolve_profile(name):
    """Return a built-in analyzer preset normalized by the config schema."""
    if not isinstance(name, str) or name not in ASSESSMENT_PROFILES:
        supported = ", ".join(ASSESSMENT_PROFILES)
        raise ValueError(
            f"Unsupported assessment profile '{name}'. Choose one of: {supported}."
        )
    return validate_config({
        "schema_version": SCHEMA_VERSION,
        "analyzers": dict(ASSESSMENT_PROFILES[name]),
    })


def load_config(path, project_root):
    """Load bounded local JSON while confining the config file to the project."""
    try:
        document = load_json_file(path, "Assessment configuration", project_root)
    except JSONInputError as error:
        raise ValueError(str(error)) from None
    return validate_config(document)
