
import argparse
import html
import re
import sys
from pathlib import Path
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

if __package__:
    from .assessment_config import (
        ASSESSMENT_PROFILES, DEFAULT_CONFIG, load_config, resolve_profile,
    )
    from .auth_analyzer import analyze_authentication, load_evidence as load_auth_evidence
    from .cookie_analyzer import analyze_cookies as run_cookie_analyzer, validate_cookies
    from .evidence_quality import assess_findings_quality
    from .evidence_provenance import validate_evidence_provenance
    from .json_input import JSONInputError, load_json_file, valid_text, valid_timestamp
else:  # Support the existing `python agent/report_generator.py` entry point.
    from assessment_config import (
        ASSESSMENT_PROFILES, DEFAULT_CONFIG, load_config, resolve_profile,
    )
    from auth_analyzer import analyze_authentication, load_evidence as load_auth_evidence
    from cookie_analyzer import analyze_cookies as run_cookie_analyzer, validate_cookies
    from evidence_quality import assess_findings_quality
    from evidence_provenance import validate_evidence_provenance
    from json_input import JSONInputError, load_json_file, valid_text, valid_timestamp

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_FILE = BASE_DIR / "evidence" / "paco_login_headers.json"
REPORT_FILE = BASE_DIR / "reports" / "paco_security_report.html"
AUTH_EVIDENCE_FILE = BASE_DIR / "evidence" / "authentication_sample.json"
PACO_HEADER_REPORT_FILE = BASE_DIR / "reports" / "paco_header_report.json"

SAFE_DISPLAY_HEADERS = {
    "server", "content-type", "transfer-encoding", "connection",
    "cache-control", "date", "content-encoding",
    "strict-transport-security", "content-security-policy",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "x-frame-options",
}
VERIFICATION_STATUSES = {"CONFIRMED", "LIKELY", "SUSPECTED", "NOT ASSESSED"}
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|"
    r"(?:access|refresh|session|api|client|id|jwt)[_-]?(?:token|secret|key|id)|"
    r"sid|session|sessionid|auth|jwt|token|api[_-]?key|password|passwd|secret|credential)"
    r"\b\s*[:=]\s*(?:(?:bearer|basic)\s+)?"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s;,&]+)"
)
NONCE_VALUE = re.compile(r"(?i)\bnonce(?:-|\s*=\s*)['\"]?[^'\";,\s>]+")
AUTH_SCHEME_VALUE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/-]+=*")


def load_evidence(path=EVIDENCE_FILE, project_root=None,
                  validate_cookie_metadata=True):
    evidence = load_json_file(path, "Report evidence", project_root)
    if not isinstance(evidence, dict):
        raise JSONInputError("Report evidence must be a JSON object.")
    return validate_evidence(
        evidence, validate_cookie_metadata=validate_cookie_metadata
    )


def load_paco_header_report(path=PACO_HEADER_REPORT_FILE, project_root=None):
    report = load_json_file(path, "PACO header report", project_root)
    if not isinstance(report, dict):
        raise JSONInputError("PACO header report must be a JSON object.")
    return report


def _valid_header_value(value):
    return valid_text(value) and not any(
        (ord(char) < 32 and char != "\t") or ord(char) == 127
        for char in value
    )


def validate_headers(headers):
    """Validate an HTTP header mapping and its displayable values."""
    if not isinstance(headers, dict):
        raise ValueError("Evidence field 'headers' must be an object.")
    for name, value in headers.items():
        if not valid_text(name) or not name.strip() or not HEADER_NAME.fullmatch(name):
            raise ValueError("Each evidence header name must be a non-empty HTTP token.")
        if not _valid_header_value(value):
            raise ValueError(f"Evidence header '{name}' must have a valid single-line text value.")


def validate_evidence(data, validate_cookie_metadata=True):
    """Validate top-level report evidence and its displayed HTTP metadata."""
    if not isinstance(data, dict):
        raise ValueError("Report evidence must be a JSON object.")
    for field in ("url", "collected_at"):
        value = data.get(field)
        if value is not None and not valid_text(value):
            raise ValueError(f"Evidence field '{field}' must be valid UTF-8 text or null.")
        if field == "collected_at" and value is not None and not valid_timestamp(value):
            raise ValueError("Evidence field 'collected_at' must be an ISO 8601 timestamp or null.")
    status = data.get("status_code")
    if status is not None and not (
        type(status) is int and 100 <= status <= 599
        or valid_text(status) and re.fullmatch(r"[1-5][0-9]{2}", status)
    ):
        raise ValueError("Evidence field 'status_code' must be an HTTP 100-599 status integer or three-digit text, or null.")

    validate_headers(data.get("headers", {}))
    if validate_cookie_metadata:
        validate_cookies(data.get("cookies", []))
    return data


def validate_header_report(report, data):
    """Validate analyzer output before any finding fields are consumed."""
    if not isinstance(report, dict):
        raise ValueError("PACO header report must be a JSON object.")
    target = report.get("target")
    if not valid_text(target) or not target.strip():
        raise ValueError("Header report requires a non-empty text field 'target'.")
    if target != data.get("url"):
        raise ValueError("PACO header report target does not match the saved evidence target.")
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("PACO header report field 'findings' must be a list.")
    allowed_statuses = {"PRESENT", "MISSING", "NOT DETECTED"}
    for index, finding in enumerate(findings):
        prefix = f"Header finding at index {index}"
        if not isinstance(finding, dict):
            raise ValueError(f"{prefix} must be an object.")
        name = finding.get("header")
        if not valid_text(name) or not HEADER_NAME.fullmatch(name):
            raise ValueError(f"{prefix} field 'header' must be a valid header name.")
        status = finding.get("status")
        if not isinstance(status, str) or status not in allowed_statuses:
            raise ValueError(f"{prefix} field 'status' must be PRESENT, MISSING, or NOT DETECTED.")
        if not valid_text(finding.get("note")):
            raise ValueError(f"{prefix} field 'note' must be valid UTF-8 text.")
        value = finding.get("value")
        if "value" not in finding or value is not None and not _valid_header_value(value):
            raise ValueError(f"{prefix} field 'value' must be valid single-line text or null.")
        severity = finding.get("severity")
        if severity is not None and not valid_text(severity):
            raise ValueError(f"{prefix} field 'severity' must be text or null.")
    return findings


def redact_sensitive_values(value):
    """Redact recognizable credentials and nonce-like values for display only."""
    text = str(value)
    text = SECRET_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[REDACTED]", text)
    text = NONCE_VALUE.sub("nonce-[REDACTED]", text)
    text = AUTH_SCHEME_VALUE.sub(lambda match: f"{match.group(1)} [REDACTED]", text)
    return text


def safe_display(value):
    return escape(redact_sensitive_values(value))


def analyze_headers(headers):
    validate_headers(headers)
    findings = []

    checks = [
        (
            "Strict-Transport-Security",
            "HSTS",
            "Review whether HTTPS-only transport is enforced."
        ),
        (
            "Content-Security-Policy",
            "Content Security Policy",
            "Review restrictions on scripts, resources and content sources."
        ),
        (
            "X-Content-Type-Options",
            "MIME Sniffing Protection",
            "Consider setting the value to nosniff."
        ),
        (
            "Referrer-Policy",
            "Referrer Policy",
            "Review whether referrer information is appropriately restricted."
        ),
        (
            "Permissions-Policy",
            "Permissions Policy",
            "Review whether unnecessary browser features should be restricted."
        ),
        (
            "X-Frame-Options",
            "Frame Protection",
            "Review clickjacking protection using CSP frame-ancestors or X-Frame-Options."
        )
    ]

    for header, title, recommendation in checks:
        value = headers.get(header)

        if value:
            findings.append({
                "category": "HTTP Header",
                "title": title,
                "status": "OBSERVED",
                "evidence": f"{header}: {value}",
                "recommendation": "Review the configured value and confirm it matches the application's requirements."
            })
        else:
            findings.append({
                "category": "HTTP Header",
                "title": title,
                "status": "NOT OBSERVED",
                "evidence": f"{header} was not present in the collected response.",
                "recommendation": recommendation
            })

    return findings


def analyze_cookies(cookies):
    cookies = validate_cookies(cookies)
    findings = []

    for cookie in cookies:
        name = cookie.get("name", "Unknown cookie")
        for field, label, recommendation in (
            ("secure", "Secure", "Confirm whether this cookie should be restricted to HTTPS connections."),
            ("httponly", "HttpOnly", "Review whether JavaScript access to this cookie is necessary."),
            ("samesite", "SameSite", "Review the required cross-site cookie behavior and CSRF protections."),
        ):
            value = cookie.get(field)
            if field == "httponly" and name.lower() == "xsrf-token" and value is False:
                continue
            elif value is True or (field == "samesite" and isinstance(value, str) and value.strip()):
                continue
            elif value is False:
                status = "REVIEW REQUIRED"
                evidence = f"{label} attribute was not observed."
            else:
                status = "NOT ASSESSED"
                evidence = f"No explicit {label} metadata was supplied."
            findings.append({
                "category": "Cookie",
                "title": f"{name}: {label}",
                "status": status,
                "evidence": evidence,
                "recommendation": recommendation,
            })

    return findings


def escape(value):
    return html.escape(str(value))


def safe_target(value):
    """Show only the URL origin so path segments cannot expose secrets."""
    try:
        parsed = urlsplit(str(value))
        if parsed.scheme.lower() in {"http", "https"} and parsed.netloc:
            host = parsed.hostname or ""
            if ":" in host:
                host = f"[{host}]"
            if parsed.port:
                host = f"{host}:{parsed.port}"
            return urlunsplit((parsed.scheme.lower(), host, "", "", ""))
    except ValueError:
        pass
    return "Local evidence"


def traceability(source, evidence_file, collection_timestamp, scope, limitations):
    """Return provenance without inferring verification from analyzer status."""
    return {
        "evidence_source": source,
        "evidence_file": str(evidence_file),
        "collection_timestamp": collection_timestamp or None,
        "assessment_scope": scope,
        "verification_status": "NOT ASSESSED",
        "limitations": list(limitations),
    }


def finding_presentation(finding, synthetic=False):
    """Explain supplied observations without promoting them to verified risks."""
    category = finding["category"]
    status = finding["status"]
    title = finding["title"]

    presentation = {
        "observed_evidence": finding["evidence"],
        "verification_steps_required": (
            "Compare this observation with the authoritative configuration or design evidence "
            "for the stated assessment scope; record any independent verification separately."
        ),
        "potential_impact_unconfirmed": (
            "Unconfirmed: no impact to a real service can be inferred from synthetic fixture data."
            if synthetic else
            "Potential impact has not been established from the supplied evidence."
        ),
        "recommended_remediation": finding["recommendation"],
        "evidence_quality": finding["evidence_quality"],
    }

    if synthetic:
        if status == "OBSERVED":
            interpretation = "The synthetic fixture records this control as present; implementation in a real system is not verified."
        elif status == "REVIEW REQUIRED":
            interpretation = "The synthetic fixture records this control as absent; this is not a finding about PACO or another real system."
        else:
            interpretation = "The synthetic fixture does not provide a usable value for this control; it is not assessed."
        presentation["observed_evidence"] = f"Synthetic fixture only: {finding['evidence']}"
        presentation["verification_steps_required"] = (
            "Do not verify against the fixture. For a real assessment, compare an authorized system's "
            "authoritative configuration or design evidence with the control requirement."
        )
        presentation["recommended_remediation"] = (
            f"Synthetic fixture guidance only: {finding['recommendation']}"
        )
        presentation["security_interpretation"] = interpretation
        return presentation

    if category == "HTTP Header":
        header = title.lower()
        if status == "OBSERVED":
            interpretation = "The header was present in the saved response; its value and effectiveness were not validated."
            impact = "No adverse impact is inferred from header presence alone; policy effectiveness was not verified."
        elif header == "strict-transport-security":
            interpretation = "Strict-Transport-Security was not observed in this response. The evidence does not show whether another response or control supplies equivalent behavior."
            impact = "Unconfirmed: if no equivalent policy applies, browsers may lack HSTS guidance for later connections. HTTPS behavior was not tested."
        elif header == "content-security-policy":
            interpretation = "Content-Security-Policy was not observed in this response; other content controls were not assessed."
            impact = "Unconfirmed: browser content restrictions supplied by this header may be absent for this response; application exploitability was not assessed."
        elif header == "csp-frame-ancestors":
            interpretation = "A frame-ancestors directive was not detected in the observed CSP value; other framing controls may still apply."
            impact = "Unconfirmed: framing may not be restricted by this directive. Frameability and clickjacking impact were not tested."
        elif header == "x-content-type-options":
            interpretation = "X-Content-Type-Options was not observed in this response."
            impact = "Unconfirmed: browser MIME sniffing behavior may not be constrained by this header; no content-type handling was tested."
        elif header == "referrer-policy":
            interpretation = "Referrer-Policy was not observed in this response; browser defaults or other controls may govern referrer behavior."
            impact = "Unconfirmed: referrer disclosure behavior was not established from this response."
        elif header == "permissions-policy":
            interpretation = "Permissions-Policy was not observed in this response; feature use and other restrictions were not assessed."
            impact = "Unconfirmed: this response does not show restrictions from this header; no feature exposure was established."
        elif header == "x-frame-options":
            interpretation = "X-Frame-Options was not observed. A CSP frame-ancestors directive may provide framing control."
            impact = "Unconfirmed: no clickjacking exposure is established; other framing controls and page behavior were not tested."
        else:
            interpretation = "The header was not observed in the saved response; no broader configuration conclusion was verified."
            impact = "No specific impact is established by the supplied response evidence."
        presentation["security_interpretation"] = interpretation
        presentation["potential_impact_unconfirmed"] = impact
        presentation["verification_steps_required"] = (
            f"Recheck the saved response evidence for {title}; compare it with the authorized deployment policy "
            "and any equivalent controls before drawing a conclusion."
        )
    elif category == "Cookie metadata":
        _, attribute = title.rsplit(": ", 1)
        if status == "NOT ASSESSED":
            interpretation = f"The {attribute} attribute was not explicitly recorded; its state is unknown."
            impact = "Unconfirmed: impact cannot be assessed without the attribute state, cookie purpose, and application context."
        elif attribute == "HttpOnly" and "XSRF-TOKEN" in title.upper():
            interpretation = "HttpOnly=false is recorded for this XSRF cookie; the existing analyzer exempts it because client-side access may be intentional."
            impact = "Unconfirmed: cookie purpose and sensitivity were not assessed, so no impact is inferred from this attribute alone."
        elif status == "REVIEW REQUIRED":
            interpretation = f"The {attribute} attribute was recorded as absent in saved cookie metadata; the cookie's purpose and broader controls were not assessed."
            if attribute == "Secure":
                impact = "Unconfirmed: if this cookie is sent over an unencrypted connection, its contents could be exposed; no transmission was tested and its value was not inspected."
            elif attribute == "HttpOnly":
                impact = "Unconfirmed: if the cookie contains sensitive data, script access could expose it; cookie contents and script behavior were not assessed."
            else:
                impact = "Unconfirmed: cross-site cookie behavior and CSRF impact depend on request flows and other controls, which were not assessed."
        else:
            interpretation = f"The {attribute} attribute was recorded as enabled/present; this alone does not establish overall cookie security."
            impact = "No adverse impact is inferred from this attribute alone; cookie purpose and surrounding controls were not assessed."
        presentation["security_interpretation"] = interpretation
        presentation["potential_impact_unconfirmed"] = impact
        presentation["verification_steps_required"] = (
            f"Review sanitized {attribute} metadata against the cookie's documented purpose and authorized configuration; "
            "do not expose or copy cookie values."
        )
    else:
        presentation["security_interpretation"] = "The finding status reflects only the deterministic analyzer result and is not an independent verification."

    if not presentation["potential_impact_unconfirmed"].startswith("Unconfirmed:"):
        presentation["potential_impact_unconfirmed"] = (
            "Unconfirmed: " + presentation["potential_impact_unconfirmed"]
        )
    return presentation


def unified_findings(data, authentication_evidence, header_report=None,
                     enabled_analyzers=None):
    """Combine saved PACO header output, PACO cookie metadata, and synthetic auth."""
    if enabled_analyzers is None:
        enabled_analyzers = {"headers": True, "cookies": True, "authentication": True}
    validate_evidence(
        data, validate_cookie_metadata=enabled_analyzers["cookies"]
    )
    if not isinstance(authentication_evidence, dict) and enabled_analyzers["authentication"]:
        raise ValueError("Authentication evidence must be a JSON object.")
    if (enabled_analyzers["authentication"]
            and authentication_evidence.get("synthetic") is not True):
        raise ValueError("Authentication input must be explicitly marked synthetic.")

    if enabled_analyzers["headers"] and header_report is None:
        header_report = load_paco_header_report(project_root=BASE_DIR)
    header_results = (
        validate_header_report(header_report, data)
        if enabled_analyzers["headers"] else []
    )

    paco_timestamp = data.get("collected_at")
    if not isinstance(paco_timestamp, str) or not paco_timestamp.strip():
        paco_timestamp = None
    paco_file = EVIDENCE_FILE.relative_to(BASE_DIR).as_posix()
    paco_header_report_file = PACO_HEADER_REPORT_FILE.relative_to(BASE_DIR).as_posix()
    auth_timestamp = (
        authentication_evidence.get("collected_at")
        if enabled_analyzers["authentication"] else None
    )
    if not isinstance(auth_timestamp, str) or not auth_timestamp.strip():
        auth_timestamp = None
    auth_file = AUTH_EVIDENCE_FILE.relative_to(BASE_DIR).as_posix()

    header_findings = []
    header_remediations = {
        "strict-transport-security": "If HTTPS is required, review HSTS configuration after confirming deployment and subdomain readiness.",
        "content-security-policy": "Review and, where appropriate, define a Content-Security-Policy that matches required content sources.",
        "csp-frame-ancestors": "Review framing controls and configure CSP frame-ancestors or X-Frame-Options where appropriate.",
        "x-content-type-options": "Consider setting X-Content-Type-Options to nosniff where compatible with the application.",
        "referrer-policy": "Choose a Referrer-Policy that matches the application's navigation and data exposure needs.",
        "permissions-policy": "Review whether Permissions-Policy should restrict browser features the application does not need.",
        "x-frame-options": "Review clickjacking protection using CSP frame-ancestors or X-Frame-Options.",
    }
    for item in header_results:
        present = item["status"] == "PRESENT"
        display_value = redact_sensitive_values(item["value"]) if item.get("value") else None
        if item["header"] == "csp-frame-ancestors" and display_value:
            observed_evidence = (
                f"Content-Security-Policy: {display_value}; "
                "frame-ancestors directive not detected."
            )
        elif display_value:
            observed_evidence = f"{item['header']}: {display_value}"
        else:
            observed_evidence = f"{item['header']} was not present in the captured response."
        header_findings.append({
            "category": "HTTP Header",
            "title": item["header"],
            "status": "OBSERVED" if present else "REVIEW REQUIRED",
            "evidence": observed_evidence,
            "recommendation": (
                "Review the configured value against the application's requirements."
                if present else header_remediations.get(item["header"], item["note"])
            ),
            "traceability": traceability(
                "PACO header analyzer report", paco_header_report_file, paco_timestamp,
                "One unauthenticated login response; HTTP security-header presence review.",
                [
                    "One saved response only; header observations do not establish a vulnerability or overall security.",
                    "This report is derived from evidence/paco_login_headers.json; sample_headers.json is not an input.",
                    "Collection time is not recorded in this evidence file; the HTTP Date header is server supplied.",
                    "Finding verification has not been independently assessed.",
                ],
            ),
        })

    cookie_results = (
        run_cookie_analyzer(data.get("cookies", []))
        if enabled_analyzers["cookies"] else []
    )
    cookie_findings = []
    for cookie in cookie_results:
        known_checks = {check["issue"]: check["note"] for check in cookie["checks"]}
        attributes = (
            ("Secure", cookie["secure"], "Secure attribute not detected"),
            ("HttpOnly", cookie["httponly"], "HttpOnly attribute not detected"),
            ("SameSite", cookie["samesite"], "SameSite attribute not detected"),
        )
        for attribute, value, issue in attributes:
            ignored_xsrf_http_only = (
                attribute == "HttpOnly" and value is False
                and cookie["cookie"].lower() == "xsrf-token"
            )
            if ignored_xsrf_http_only:
                status = "OBSERVED"
                evidence_text = "HttpOnly was recorded as false; the existing cookie analyzer exempts XSRF-TOKEN from this check."
                recommendation = "Confirm client-side access is required for this XSRF cookie."
            elif value is True:
                status = "OBSERVED"
                evidence_text = f"{attribute} metadata was recorded as enabled/present."
                recommendation = "Confirm the attribute matches intended cookie behavior."
            elif value is False:
                status = "REVIEW REQUIRED"
                evidence_text = known_checks.get(issue, f"{attribute} metadata was recorded as absent.")
                recommendation = {
                    "Secure": "If this cookie should be HTTPS-only, set Secure after confirming application requirements.",
                    "HttpOnly": "If script access is not required, set HttpOnly after reviewing application behavior.",
                    "SameSite": "Choose an appropriate SameSite value and review compatibility with the application's CSRF protections.",
                }[attribute]
            else:
                status = "NOT ASSESSED"
                evidence_text = f"No explicit {attribute} metadata was supplied."
                recommendation = f"Collect sanitized {attribute} metadata and review it against the documented cookie purpose."
            cookie_findings.append({
                "category": "Cookie metadata",
                "title": f"{cookie['cookie']}: {attribute}",
                "status": status,
                "evidence": evidence_text,
                "recommendation": recommendation,
                "traceability": traceability(
                    "Saved PACO cookie attribute metadata", paco_file, paco_timestamp,
                    "Cookie security attributes in one unauthenticated login response; cookie values excluded.",
                    [
                        "Only saved cookie attribute metadata was reviewed; no cookie values were read or reported.",
                        "One response does not establish behavior across the application or later sessions.",
                        "Collection time is not recorded in this evidence file; the HTTP Date header is server supplied.",
                        "Finding verification has not been independently assessed.",
                    ],
                ),
            })

    auth_findings = (
        analyze_authentication(authentication_evidence)
        if enabled_analyzers["authentication"] else []
    )
    for finding in auth_findings:
        finding["traceability"] = traceability(
            "Synthetic authentication control fixture", auth_file, auth_timestamp,
            "Synthetic control assertions only; no real service or authentication flow was assessed.",
            [
                "Synthetic fixture data is not a finding about PACO or another real service.",
                "Boolean assertions are not independently verified implementation evidence.",
                "No live checks, credentials, cookies, or session data were used.",
            ],
        )
    assessed_findings = assess_findings_quality(
        header_findings + cookie_findings + auth_findings
    )
    header_end = len(header_findings)
    cookie_end = header_end + len(cookie_findings)
    header_findings = assessed_findings[:header_end]
    cookie_findings = assessed_findings[header_end:cookie_end]
    auth_findings = assessed_findings[cookie_end:]
    for finding in header_findings + cookie_findings:
        finding["presentation"] = finding_presentation(finding)
    for finding in auth_findings:
        finding["presentation"] = finding_presentation(finding, synthetic=True)
    return header_findings, cookie_findings, auth_findings


def validate_render_findings(findings, group_name):
    """Reject malformed finding metadata before HTML rendering begins."""
    if not isinstance(findings, list):
        raise ValueError(f"{group_name.capitalize()} findings must be a list.")
    text_fields = (
        "observed_evidence", "security_interpretation",
        "verification_steps_required", "potential_impact_unconfirmed",
        "recommended_remediation",
    )
    for index, finding in enumerate(findings):
        prefix = f"{group_name.capitalize()} finding at index {index}"
        if not isinstance(finding, dict):
            raise ValueError(f"{prefix} must be an object.")
        for field in ("title", "status"):
            if not valid_text(finding.get(field)):
                raise ValueError(f"{prefix} field '{field}' must be valid UTF-8 text.")
        presentation = finding.get("presentation")
        if not isinstance(presentation, dict):
            raise ValueError(f"{prefix} field 'presentation' must be an object.")
        for field in text_fields:
            if not valid_text(presentation.get(field)):
                raise ValueError(f"{prefix} presentation field '{field}' must be text.")
        quality = presentation.get("evidence_quality")
        if not isinstance(quality, dict):
            raise ValueError(f"{prefix} Evidence Quality must be an object.")
        if not valid_text(quality.get("level")):
            raise ValueError(f"{prefix} Evidence Quality field 'level' must be text.")
        reasons = quality.get("reasons")
        if not isinstance(reasons, list) or any(not valid_text(item) for item in reasons):
            raise ValueError(f"{prefix} Evidence Quality reasons must be a list of text.")
        for field in ("synthetic_evidence", "independent_verification_record_present"):
            if type(quality.get(field)) is not bool:
                raise ValueError(f"{prefix} Evidence Quality field '{field}' must be boolean.")
        trace = finding.get("traceability")
        if not isinstance(trace, dict):
            raise ValueError(f"{prefix} field 'traceability' must be an object.")
        for field in ("evidence_source", "evidence_file", "assessment_scope", "verification_status"):
            if not valid_text(trace.get(field)):
                raise ValueError(f"{prefix} traceability field '{field}' must be text.")
        timestamp = trace.get("collection_timestamp")
        if timestamp is not None and not valid_timestamp(timestamp):
            raise ValueError(f"{prefix} traceability field 'collection_timestamp' must be an ISO 8601 timestamp or null.")
        limitations = trace.get("limitations")
        if not isinstance(limitations, list) or any(not valid_text(item) for item in limitations):
            raise ValueError(f"{prefix} traceability limitations must be a list of text.")


def build_unified_report(data, header_findings, cookie_findings, auth_findings,
                         config=None):
    """Render actual PACO evidence and synthetic auth evidence in distinct sections."""
    config = config or DEFAULT_CONFIG
    validate_evidence(
        data, validate_cookie_metadata=config["analyzers"]["cookies"]
    )
    validate_render_findings(header_findings, "header")
    validate_render_findings(cookie_findings, "cookie")
    validate_render_findings(auth_findings, "authentication")
    enabled = config["analyzers"]
    preferences = config["report"]
    scope = config["scope"]
    def safe_evidence_reference(value):
        try:
            candidate = Path(str(value))
            if candidate.is_absolute():
                resolved = candidate.resolve()
                try:
                    return resolved.relative_to(BASE_DIR.resolve()).as_posix()
                except ValueError:
                    return candidate.name or "External evidence path"
            if ".." in candidate.parts:
                return candidate.name or "Rejected evidence path"
            return candidate.as_posix()
        except (OSError, RuntimeError, TypeError, ValueError):
            return "Invalid evidence path"

    provenance_records = {}
    for finding in header_findings + cookie_findings + auth_findings:
        metadata = finding.get("traceability", {})
        evidence_file = metadata.get("evidence_file")
        source = metadata.get("evidence_source")
        if isinstance(evidence_file, str) and evidence_file not in provenance_records:
            provenance_records[evidence_file] = validate_evidence_provenance(
                evidence_file,
                {"evidence_source": source, "evidence_file": evidence_file},
                project_root=BASE_DIR,
            )
    provenance_rows = "".join(
        "<tr>" + "".join(
            f"<td>{safe_display(value)}</td>" for value in (
                safe_evidence_reference(item["evidence_file"]), item["status"], item["sha256"] or "Not available",
                "; ".join(item["details"]),
            )
        ) + "</tr>"
        for item in provenance_records.values()
    )
    def finding_table(findings):
        def metadata_details(metadata):
            fields = (
                ("Evidence source", metadata["evidence_source"]),
                ("Evidence file", safe_evidence_reference(metadata["evidence_file"])),
                ("Collection timestamp", metadata["collection_timestamp"] or "Not recorded"),
                ("Assessment scope", metadata["assessment_scope"]),
                ("Verification status", metadata["verification_status"]),
                ("Limitations", "; ".join(metadata["limitations"])),
            )
            return "<div class=\"traceability\"><strong>Traceability</strong><dl>" + "".join(
                f"<dt><strong>{escape(label)}</strong></dt><dd>{safe_display(value)}</dd>"
                for label, value in fields
            ) + "</dl></div>"

        presentation_fields = (
            ("observed_evidence", "Observed evidence"),
            ("security_interpretation", "Security interpretation"),
            ("verification_steps_required", "Verification steps required"),
            ("potential_impact_unconfirmed", "Potential impact (unconfirmed)"),
            ("recommended_remediation", "Recommended remediation"),
            ("evidence_quality", "Evidence Quality"),
        )
        def render_value(finding, key):
            value = finding["presentation"][key]
            if key != "evidence_quality":
                return safe_display(value)
            quality = value
            reasons = " ".join(quality["reasons"])
            synthetic_label = "Yes" if quality["synthetic_evidence"] else "No"
            verification_label = (
                "Yes" if quality["independent_verification_record_present"] else "No"
            )
            return (
                f"<strong>Quality level:</strong> {safe_display(quality['level'])}<br>"
                f"<strong>Explanation/reasons:</strong> {safe_display(reasons)}<br>"
                f"<strong>Synthetic evidence:</strong> {escape(synthetic_label)}<br>"
                "<strong>Independent verification record present:</strong> "
                f"{escape(verification_label)}"
            )
        rows = "".join(
            "<tr>" + "".join(
                f"<td>{safe_display(finding['title'])}</td><td>{safe_display(finding['status'])}</td>"
                + "".join(
                    f"<td>{render_value(finding, key)}</td>"
                    for key, _ in presentation_fields
                )
                + f"<td>{metadata_details(finding['traceability'])}</td></tr>"
            )
            for finding in findings
        )
        return (
            "<table><tr><th>Check</th><th>Status</th>"
            + "".join(f"<th>{escape(label)}</th>" for _, label in presentation_fields)
            + f"<th>Traceability metadata</th></tr>{rows}</table>"
        )

    headers = data.get("headers", {})
    header_rows = "".join(
        f"<tr><td>{escape(name)}</td><td>{safe_display(value)}</td></tr>"
        for name, value in headers.items()
        if name.lower() in SAFE_DISPLAY_HEADERS
    )
    cookie_rows = "".join(
        "<tr>" + "".join(
            f"<td>{safe_display(cookie.get(key) if cookie.get(key) is not None else 'Not observed')}</td>"
            for key in ("name", "secure", "httponly", "samesite", "path")
        ) + "</tr>"
        for cookie in data.get("cookies", [])
    ) if enabled["cookies"] else ""
    synthetic_findings = [
        {**item, "evidence": f"Synthetic fixture: {item['evidence']}"}
        for item in auth_findings
    ]
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    def report_section(name, heading, content, has_findings=True):
        if not enabled[name] or (not preferences["include_empty_sections"] and not has_findings):
            return ""
        return f"<section><h2>{heading}</h2>{content}</section>"

    scope_section = ""
    if preferences["include_assessment_scope"] and scope:
        scope_parts = []
        for key, label in (("assessment_name", "Assessment"), ("description", "Description"),
                           ("in_scope", "In scope"), ("out_of_scope", "Out of scope")):
            if key in scope:
                values = scope[key] if isinstance(scope[key], list) else [scope[key]]
                scope_parts.append(
                    f"<p><strong>{escape(label)}:</strong> "
                    f"{safe_display('; '.join(values))}</p>"
                )
        scope_section = "<section><h2>Assessment scope metadata</h2>" + "".join(scope_parts) + "</section>"

    header_section = report_section(
        "headers", "1. Actual PACO evidence: HTTP headers",
        "<p>Results below come only from the local PACO response evidence file.</p>"
        + (f"<table><tr><th>Header</th><th>Captured value</th></tr>{header_rows}</table>" if preferences["include_empty_sections"] or header_findings else "")
        + finding_table(header_findings), bool(header_findings),
    )
    cookie_section = report_section(
        "cookies", "2. Actual PACO evidence: cookie attributes",
        "<p>Cookie values are never included. Only names and security attributes from local metadata are shown.</p>"
        + (f"<table><tr><th>Cookie name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Path</th></tr>{cookie_rows}</table>" if preferences["include_empty_sections"] or cookie_findings else "")
        + finding_table(cookie_findings), bool(cookie_findings),
    )
    auth_section = report_section(
        "authentication", "3. Synthetic authentication evidence — NOT PACO FINDINGS",
        "<div class=\"notice\"><strong>Separate synthetic fixture.</strong> These results are illustrative test data and do not describe PACO or any real service.</div>"
        + finding_table(synthetic_findings), bool(auth_findings),
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberAI Unified Security Assessment</title>
<style>
body {{font-family:Arial,sans-serif;margin:0;padding:25px;background:#f3f5f8;color:#202938}}
main {{max-width:1200px;margin:auto}} section {{background:white;padding:22px;margin-bottom:20px;border-radius:10px;overflow-x:auto}}
h1,h2 {{color:#17365d}} table {{border-collapse:collapse;width:100%;min-width:650px}}
th,td {{border:1px solid #dce1e8;padding:11px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th {{background:#eaf0f7}} .notice {{background:#fff5dc;padding:15px;border-left:4px solid #d99a16}}
.traceability {{min-width:260px}} .traceability dl {{margin:8px 0 0}}
.traceability dt {{margin-top:7px}} .traceability dd {{margin:2px 0 0 12px}}
</style></head><body><main>
<section><h1>CyberAI Unified Security Assessment</h1>
<p><strong>Actual evidence target:</strong> {safe_display(safe_target(data.get('url', 'Local evidence')))}</p>
<p><strong>HTTP status:</strong> {escape(data.get('status_code', 'Unknown'))}</p>
<p><strong>Report generated:</strong> {escape(generated)}</p>
<p><strong>Assessment method:</strong> Deterministic analysis of local evidence; no live requests.</p></section>
{scope_section}
{header_section}
{cookie_section}
{auth_section}
<section><h2>4. Evidence provenance validation</h2>
<p>Checks are deterministic and local: file existence, JSON readability, required provenance metadata, source consistency where the file embeds a source, and SHA-256 integrity digest. The digest is informational unless a trusted recorded digest is supplied; this check does not authenticate evidence or verify findings.</p>
<table><tr><th>Evidence file</th><th>Validation status</th><th>SHA-256</th><th>Details</th></tr>{provenance_rows}</table>
<p>Provenance validation never changes verification status or confirms a vulnerability. Evidence files are opened read-only; no network requests are made.</p></section>
<section><h2>5. Limitations and method</h2><ul>
<li>PACO header and cookie results reflect only the saved local evidence; no website was contacted.</li>
<li>Authentication results reflect explicit booleans in a separate synthetic fixture.</li>
<li>Authentication controls marked OBSERVED are documented assertions, not proof of implementation.</li>
<li>Missing, null, and non-boolean authentication evidence is NOT ASSESSED.</li>
<li>Cookie values, passwords, authorization headers, and session tokens are excluded.</li>
<li>Findings are deterministic review prompts, not AI-generated vulnerability decisions or confirmed vulnerabilities.</li>
</ul></section>
</main></body></html>"""


def build_report(data, findings):
    validate_evidence(data)
    if not isinstance(findings, list):
        raise ValueError("Report findings must be a list.")
    rows = ""

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Each report finding must be an object.")
        for field in ("category", "title", "status", "evidence", "recommendation"):
            if not valid_text(finding.get(field)):
                raise ValueError(f"Report finding field '{field}' must be valid UTF-8 text.")
        rows += f"""
        <tr>
            <td>{safe_display(finding['category'])}</td>
            <td>{safe_display(finding['title'])}</td>
            <td><strong>{safe_display(finding['status'])}</strong></td>
            <td>{safe_display(finding['evidence'])}</td>
            <td>{safe_display(finding['recommendation'])}</td>
        </tr>
        """

    headers = data.get("headers", {})

    header_rows = ""
    for name, value in headers.items():
        if name.lower() not in SAFE_DISPLAY_HEADERS:
            continue
        header_rows += f"""
        <tr>
            <td>{escape(name)}</td>
            <td>{safe_display(value)}</td>
        </tr>
        """

    cookie_rows = ""
    for cookie in data.get("cookies", []):
        secure = cookie.get("secure")
        httponly = cookie.get("httponly")
        samesite = cookie.get("samesite")
        cookie_rows += f"""
        <tr>
            <td>{safe_display(cookie.get('name', 'Unknown'))}</td>
            <td>{safe_display(secure if secure is not None else 'NOT ASSESSED')}</td>
            <td>{safe_display(httponly if httponly is not None else 'NOT ASSESSED')}</td>
            <td>{safe_display(samesite if samesite else 'NOT ASSESSED')}</td>
            <td>{safe_display(cookie.get('path') or 'Not observed')}</td>
        </tr>
        """

    review_count = sum(
        1 for item in findings
        if item["status"] in ("NOT OBSERVED", "REVIEW REQUIRED")
    )

    generated = datetime.now().astimezone().strftime(
        "%Y-%m-%d %H:%M:%S %Z"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberAI Security Assessment</title>
<style>
body {{
    font-family: Arial, sans-serif;
    margin: 0;
    padding: 25px;
    background: #f3f5f8;
    color: #202938;
}}
main {{
    max-width: 1200px;
    margin: auto;
}}
section {{
    background: white;
    padding: 22px;
    margin-bottom: 20px;
    border-radius: 10px;
    box-shadow: 0 2px 8px #0000000d;
    overflow-x: auto;
}}
h1, h2 {{ color: #17365d; }}
table {{
    border-collapse: collapse;
    width: 100%;
    min-width: 650px;
}}
th, td {{
    border: 1px solid #dce1e8;
    padding: 11px;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
}}
th {{ background: #eaf0f7; }}
.notice {{
    background: #fff5dc;
    padding: 15px;
    border-left: 4px solid #d99a16;
}}
.muted {{ color: #64748b; }}
@media print {{
    body {{ background: white; padding: 0; }}
    section {{ box-shadow: none; }}
}}
</style>
</head>
<body>
<main>

<section>
<h1>CyberAI Security Assessment</h1>
<p><strong>Target:</strong> {safe_display(safe_target(data.get('url', 'Unknown')))}</p>
<p><strong>HTTP status:</strong> {escape(data.get('status_code', 'Unknown'))}</p>
<p><strong>Report generated:</strong> {escape(generated)}</p>
<p><strong>Review items:</strong> {review_count}</p>
</section>

<section>
<h2>1. Assessment Scope</h2>
<p>This report analyzes evidence from one unauthenticated HTTP GET
request to the public login page. It examines observed HTTP response
headers and cookie security attributes.</p>
<div class="notice">
<strong>Important limitation:</strong> This is an initial,
limited assessment. It does not establish that the application
is secure or vulnerable. Authenticated behavior, role-based access
control, application logic and other areas have not been assessed
by this evidence collection.
</div>
</section>

<section>
<h2>2. HTTP Response Headers</h2>
<table>
<tr><th>Header</th><th>Observed value</th></tr>
{header_rows}
</table>
</section>

<section>
<h2>3. Cookie Metadata</h2>
<p>Cookie values are deliberately excluded from this report.</p>
<table>
<tr>
<th>Cookie name</th><th>Secure</th><th>HttpOnly</th>
<th>SameSite</th><th>Path</th>
</tr>
{cookie_rows}
</table>
</section>

<section>
<h2>4. Findings and Recommendations</h2>
<table>
<tr>
<th>Category</th><th>Check</th><th>Status</th>
<th>Evidence</th><th>Recommendation</th>
</tr>
{rows}
</table>
</section>

<section>
<h2>5. Assessment Method and Limitations</h2>
<ul>
<li>One unauthenticated GET request was used for evidence collection.</li>
<li>Only the captured response was analyzed.</li>
<li>Missing attributes are review items, not automatically confirmed vulnerabilities.</li>
<li>Cookie values and session tokens are not included.</li>
<li>No exploitation, data modification or destructive testing was performed.</li>
<li>Further testing requires appropriate authorization and a defined scope.</li>
</ul>
</section>

<p class="muted">Generated locally by CyberAI. Findings require human review.</p>
</main>
</body>
</html>"""


def main(evidence_file=EVIDENCE_FILE, auth_evidence_file=AUTH_EVIDENCE_FILE,
         header_report_file=PACO_HEADER_REPORT_FILE, report_file=REPORT_FILE,
         config_path=None, profile=None):
    try:
        if config_path is not None and profile is not None:
            raise ValueError("--config and --profile cannot be used together; choose one.")
        # Configuration is fully validated before any evidence is opened.
        if profile is not None:
            config = resolve_profile(profile)
        elif config_path is not None:
            config = load_config(config_path, BASE_DIR)
        else:
            config = DEFAULT_CONFIG
        data = load_evidence(
            evidence_file,
            project_root=BASE_DIR,
            validate_cookie_metadata=config["analyzers"]["cookies"],
        )
        authentication_evidence = None
        if config["analyzers"]["authentication"]:
            authentication_evidence = load_auth_evidence(
                auth_evidence_file, project_root=BASE_DIR
            )
        header_report = None
        if config["analyzers"]["headers"]:
            header_report = load_paco_header_report(
                header_report_file, project_root=BASE_DIR
            )
        header_findings, cookie_findings, auth_findings = unified_findings(
            data, authentication_evidence, header_report, config["analyzers"]
        )
        findings = header_findings + cookie_findings
        report = build_unified_report(
            data, header_findings, cookie_findings, auth_findings, config
        )

        report_file = Path(report_file)
        report_file.parent.mkdir(parents=True, exist_ok=True)
        report_file.write_text(report, encoding="utf-8")
    except (JSONInputError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("ERROR: Report inputs or output could not be accessed.", file=sys.stderr)
        return 2

    print("===== CYBERAI REPORT GENERATOR =====")
    print("Target:", safe_target(data.get("url", "Unknown")))
    print("HTTP status:", data.get("status_code", "Unknown"))
    print("Findings requiring review (headers/cookies):", sum(
        1 for item in findings
        if item["status"] in ("NOT OBSERVED", "REVIEW REQUIRED")
    ))
    print("Total header/cookie checks:", len(findings))
    print("Report created:", report_file)
    print("Synthetic authentication checks:", len(auth_findings))
    print("Cookie values, passwords, or session tokens included: NO")
    print("===== REPORT GENERATION COMPLETE =====")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate a report from saved local CyberAI evidence.")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--config", type=Path, help="Optional project-local assessment configuration JSON.")
    selection.add_argument(
        "--profile", choices=tuple(ASSESSMENT_PROFILES),
        help="Built-in analyzer profile.",
    )
    args = parser.parse_args()
    raise SystemExit(main(config_path=args.config, profile=args.profile))
