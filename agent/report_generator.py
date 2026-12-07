
import json
import html
from pathlib import Path
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

if __package__:
    from .auth_analyzer import analyze_authentication, load_evidence as load_auth_evidence
    from .cookie_analyzer import analyze_cookies as run_cookie_analyzer
    from .evidence_quality import assess_findings_quality
    from .evidence_provenance import validate_evidence_provenance
else:  # Support the existing `python agent/report_generator.py` entry point.
    from auth_analyzer import analyze_authentication, load_evidence as load_auth_evidence
    from cookie_analyzer import analyze_cookies as run_cookie_analyzer
    from evidence_quality import assess_findings_quality
    from evidence_provenance import validate_evidence_provenance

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


def load_evidence():
    if not EVIDENCE_FILE.exists():
        raise FileNotFoundError(
            f"Evidence file not found: {EVIDENCE_FILE}"
        )

    with EVIDENCE_FILE.open("r", encoding="utf-8") as file:
        return json.load(file)


def load_paco_header_report(path=PACO_HEADER_REPORT_FILE):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"PACO header analysis report not found: {path}. "
            "Generate it from evidence/paco_login_headers.json first."
        )
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def analyze_headers(headers):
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
    findings = []

    for cookie in cookies:
        name = cookie.get("name", "Unknown cookie")

        if not cookie.get("secure", False):
            findings.append({
                "category": "Cookie",
                "title": f"{name}: Secure attribute",
                "status": "REVIEW REQUIRED",
                "evidence": "Secure attribute was not observed.",
                "recommendation": "Confirm whether this cookie should be restricted to HTTPS connections."
            })

        if not cookie.get("httponly", False) and name.lower() != "xsrf-token":
            findings.append({
                "category": "Cookie",
                "title": f"{name}: HttpOnly attribute",
                "status": "REVIEW REQUIRED",
                "evidence": "HttpOnly attribute was not observed.",
                "recommendation": "Review whether JavaScript access to this cookie is necessary."
            })

        if not cookie.get("samesite"):
            findings.append({
                "category": "Cookie",
                "title": f"{name}: SameSite attribute",
                "status": "REVIEW REQUIRED",
                "evidence": "SameSite attribute was not explicitly observed.",
                "recommendation": "Review the required cross-site cookie behavior and CSRF protections."
            })

    return findings


def escape(value):
    return html.escape(str(value))


def safe_target(value):
    """Omit URL credentials, query strings, and fragments from reports."""
    try:
        parsed = urlsplit(str(value))
        if parsed.scheme and parsed.netloc:
            host = parsed.hostname or ""
            if parsed.port:
                host = f"{host}:{parsed.port}"
            return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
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


def unified_findings(data, authentication_evidence, header_report=None):
    """Combine saved PACO header output, PACO cookie metadata, and synthetic auth."""
    if authentication_evidence.get("synthetic") is not True:
        raise ValueError("Authentication input must be explicitly marked synthetic.")

    if header_report is None:
        header_report = load_paco_header_report()
    if not isinstance(header_report, dict):
        raise ValueError("PACO header report must be a JSON object.")
    if header_report.get("target") != data.get("url"):
        raise ValueError(
            "PACO header report target does not match the saved PACO evidence target."
        )
    header_results = header_report.get("findings")
    if not isinstance(header_results, list):
        raise ValueError("PACO header report must contain a findings list.")

    paco_timestamp = data.get("collected_at")
    if not isinstance(paco_timestamp, str) or not paco_timestamp.strip():
        paco_timestamp = None
    paco_file = EVIDENCE_FILE.relative_to(BASE_DIR).as_posix()
    paco_header_report_file = PACO_HEADER_REPORT_FILE.relative_to(BASE_DIR).as_posix()
    auth_timestamp = authentication_evidence.get("collected_at")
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
        if item["header"] == "csp-frame-ancestors" and item.get("value"):
            observed_evidence = (
                f"Content-Security-Policy: {item['value']}; "
                "frame-ancestors directive not detected."
            )
        elif item.get("value"):
            observed_evidence = f"{item['header']}: {item['value']}"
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

    cookie_results = run_cookie_analyzer(data.get("cookies", []))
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

    auth_findings = analyze_authentication(authentication_evidence)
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


def build_unified_report(data, header_findings, cookie_findings, auth_findings):
    """Render actual PACO evidence and synthetic auth evidence in distinct sections."""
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
            f"<td>{escape(value)}</td>" for value in (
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
                f"<dt><strong>{escape(label)}</strong></dt><dd>{escape(value)}</dd>"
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
                return escape(value)
            quality = value
            reasons = " ".join(quality["reasons"])
            synthetic_label = "Yes" if quality["synthetic_evidence"] else "No"
            verification_label = (
                "Yes" if quality["independent_verification_record_present"] else "No"
            )
            return (
                f"<strong>Quality level:</strong> {escape(quality['level'])}<br>"
                f"<strong>Explanation/reasons:</strong> {escape(reasons)}<br>"
                f"<strong>Synthetic evidence:</strong> {escape(synthetic_label)}<br>"
                "<strong>Independent verification record present:</strong> "
                f"{escape(verification_label)}"
            )
        rows = "".join(
            "<tr>" + "".join(
                f"<td>{escape(finding['title'])}</td><td>{escape(finding['status'])}</td>"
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
        f"<tr><td>{escape(name)}</td><td>{escape(value)}</td></tr>"
        for name, value in headers.items()
        if name.lower() in SAFE_DISPLAY_HEADERS
    )
    cookie_rows = "".join(
        "<tr>" + "".join(
            f"<td>{escape(cookie.get(key) if cookie.get(key) is not None else 'Not observed')}</td>"
            for key in ("name", "secure", "httponly", "samesite", "path")
        ) + "</tr>"
        for cookie in data.get("cookies", [])
    )
    synthetic_findings = [
        {**item, "evidence": f"Synthetic fixture: {item['evidence']}"}
        for item in auth_findings
    ]
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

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
<p><strong>Actual evidence target:</strong> {escape(safe_target(data.get('url', 'Local evidence')))}</p>
<p><strong>HTTP status:</strong> {escape(data.get('status_code', 'Unknown'))}</p>
<p><strong>Report generated:</strong> {escape(generated)}</p>
<p><strong>Assessment method:</strong> Deterministic analysis of local evidence; no live requests.</p></section>
<section><h2>1. Actual PACO evidence: HTTP headers</h2>
<p>Results below come only from the local PACO response evidence file.</p>
<table><tr><th>Header</th><th>Captured value</th></tr>{header_rows}</table>
{finding_table(header_findings)}</section>
<section><h2>2. Actual PACO evidence: cookie attributes</h2>
<p>Cookie values are never included. Only names and security attributes from local metadata are shown.</p>
<table><tr><th>Cookie name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Path</th></tr>{cookie_rows}</table>
{finding_table(cookie_findings)}</section>
<section><h2>3. Synthetic authentication evidence — NOT PACO FINDINGS</h2>
<div class="notice"><strong>Separate synthetic fixture.</strong> These results are illustrative test data and do not describe PACO or any real service.</div>
{finding_table(synthetic_findings)}</section>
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
    rows = ""

    for finding in findings:
        rows += f"""
        <tr>
            <td>{escape(finding['category'])}</td>
            <td>{escape(finding['title'])}</td>
            <td><strong>{escape(finding['status'])}</strong></td>
            <td>{escape(finding['evidence'])}</td>
            <td>{escape(finding['recommendation'])}</td>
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
            <td>{escape(value)}</td>
        </tr>
        """

    cookie_rows = ""
    for cookie in data.get("cookies", []):
        cookie_rows += f"""
        <tr>
            <td>{escape(cookie.get('name', 'Unknown'))}</td>
            <td>{escape(cookie.get('secure', False))}</td>
            <td>{escape(cookie.get('httponly', False))}</td>
            <td>{escape(cookie.get('samesite') or 'Not observed')}</td>
            <td>{escape(cookie.get('path') or 'Not observed')}</td>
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
<p><strong>Target:</strong> {escape(safe_target(data.get('url', 'Unknown')))}</p>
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
         header_report_file=PACO_HEADER_REPORT_FILE, report_file=REPORT_FILE):
    with Path(evidence_file).open("r", encoding="utf-8") as file:
        data = json.load(file)
    authentication_evidence = load_auth_evidence(auth_evidence_file)
    header_report = load_paco_header_report(header_report_file)
    header_findings, cookie_findings, auth_findings = unified_findings(
        data, authentication_evidence, header_report
    )
    findings = header_findings + cookie_findings
    report = build_unified_report(data, header_findings, cookie_findings, auth_findings)

    report_file = Path(report_file)
    report_file.parent.mkdir(parents=True, exist_ok=True)
    report_file.write_text(report, encoding="utf-8")

    print("===== CYBERAI REPORT GENERATOR =====")
    print("Target:", data.get("url", "Unknown"))
    print("HTTP status:", data.get("status_code", "Unknown"))
    print("Findings requiring review:", sum(
        1 for item in findings
        if item["status"] in ("NOT OBSERVED", "REVIEW REQUIRED")
    ))
    print("Total checks:", len(findings))
    print("Report created:", report_file)
    print("Synthetic authentication checks:", len(auth_findings))
    print("Cookie values, passwords, or session tokens included: NO")
    print("===== REPORT GENERATION COMPLETE =====")


if __name__ == "__main__":
    main()
