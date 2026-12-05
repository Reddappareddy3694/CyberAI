
import argparse
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE_FILE = BASE_DIR / "evidence" / "sample_headers.json"
DEFAULT_OUTPUT_FILE = BASE_DIR / "reports" / "header_report.json"

# Keep the original module constant available for callers that import it.
EVIDENCE_FILE = DEFAULT_EVIDENCE_FILE
REPORT_FILE = DEFAULT_OUTPUT_FILE

def analyze_headers(data):
    headers = {
        key.lower(): value.strip()
        for key, value in data.get("headers", {}).items()
    }

    results = []

    # HSTS
    hsts = headers.get("strict-transport-security")
    results.append({
        "header": "strict-transport-security",
        "status": "MISSING" if not hsts else "PRESENT",
        "severity": "MEDIUM" if not hsts else "INFO",
        "value": hsts,
        "note": "Missing HSTS" if not hsts else "HSTS advertised"
    })

    # CSP
    csp = headers.get("content-security-policy")
    results.append({
        "header": "content-security-policy",
        "status": "MISSING" if not csp else "PRESENT",
        "severity": "MEDIUM" if not csp else "INFO",
        "value": csp,
        "note": "Missing CSP" if not csp else "CSP advertised"
    })

    # CSP frame protection
    if csp:
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        results.append({
            "header": "csp-frame-ancestors",
            "status": "PRESENT" if has_frame_ancestors else "NOT DETECTED",
            "severity": "INFO" if has_frame_ancestors else "REVIEW",
            "value": csp,
            "note": (
                "Frame restriction directive detected"
                if has_frame_ancestors
                else "Review framing protection"
            )
        })

    # X-Content-Type-Options
    xcto = headers.get("x-content-type-options")
    valid_xcto = xcto and xcto.lower() == "nosniff"
    results.append({
        "header": "x-content-type-options",
        "status": "PRESENT" if xcto else "MISSING",
        "severity": "INFO" if valid_xcto else "REVIEW",
        "value": xcto,
        "note": "nosniff configured" if valid_xcto else "Check nosniff value"
    })

    # Referrer Policy
    referrer = headers.get("referrer-policy")
    results.append({
        "header": "referrer-policy",
        "status": "PRESENT" if referrer else "MISSING",
        "severity": "INFO" if referrer else "REVIEW",
        "value": referrer,
        "note": "Policy advertised" if referrer else "No policy detected"
    })

    # Permissions Policy
    permissions = headers.get("permissions-policy")
    results.append({
        "header": "permissions-policy",
        "status": "PRESENT" if permissions else "MISSING",
        "severity": "REVIEW" if not permissions else "INFO",
        "value": permissions,
        "note": "Policy advertised" if permissions else "No policy detected"
    })

    # X-Frame-Options
    xfo = headers.get("x-frame-options")
    results.append({
        "header": "x-frame-options",
        "status": "PRESENT" if xfo else "MISSING",
        "severity": "REVIEW" if not xfo else "INFO",
        "value": xfo,
        "note": "Legacy framing header advertised"
        if xfo else "Header absent; review CSP frame-ancestors"
    })

    return results


def load_evidence(evidence_path=DEFAULT_EVIDENCE_FILE):
    with Path(evidence_path).open("r", encoding="utf-8") as file:
        evidence = json.load(file)
    return evidence


def build_report(evidence):
    results = analyze_headers(evidence)
    return {
        "target": evidence.get("url"),
        "http_status": evidence.get("status_code"),
        "analysis_type": "HTTP Security Header Review",
        "findings": results
    }


def write_report(evidence_path=DEFAULT_EVIDENCE_FILE,
                 output_path=DEFAULT_OUTPUT_FILE):
    evidence = load_evidence(evidence_path)
    report = build_report(evidence)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)
    return evidence, report, output_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze saved HTTP response headers.")
    parser.add_argument(
        "--evidence",
        type=Path,
        default=DEFAULT_EVIDENCE_FILE,
        help=f"Local evidence JSON (default: {DEFAULT_EVIDENCE_FILE})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_FILE,
        help=f"Report JSON output (default: {DEFAULT_OUTPUT_FILE})",
    )
    args = parser.parse_args(argv)

    evidence, report, report_file = write_report(args.evidence, args.output)
    results = report["findings"]

    print("Report saved to:", report_file)

    print("\n===== SECURITY HEADER VALUE ANALYSIS =====")
    print("URL:", evidence.get("url"))
    print("HTTP Status:", evidence.get("status_code"))

    for item in results:
        print(f"\n[{item['severity']}] {item['header']}")
        print("Status:", item["status"])
        print("Note:", item["note"])

        if item["value"] is not None:
            print("Value:", item["value"])

    print("\n===== ANALYSIS COMPLETE =====")


if __name__ == "__main__":
    main()
