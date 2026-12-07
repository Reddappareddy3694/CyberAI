
from pathlib import Path

if __package__:
    from .json_input import JSONInputError, load_json_file, valid_text
else:  # Support the existing direct script entry point.
    from json_input import JSONInputError, load_json_file, valid_text

EVIDENCE_FILE = (
    Path(__file__).parent.parent
    / "evidence"
    / "paco_login_headers.json"
)


def analyze_cookies(cookies):
    cookies = validate_cookies(cookies)
    results = []

    for cookie in cookies:
        name = cookie.get("name", "UNKNOWN")
        secure = cookie.get("secure")
        httponly = cookie.get("httponly")
        samesite = cookie.get("samesite")

        checks = []

        if secure is False:
            checks.append({
                "issue": "Secure attribute not detected",
                "severity": "REVIEW",
                "note": "Check whether this cookie is intended for HTTPS-only use."
            })

        if httponly is False and name.lower() != "xsrf-token":
            checks.append({
                "issue": "HttpOnly attribute not detected",
                "severity": "REVIEW",
                "note": "Review whether client-side JavaScript needs cookie access."
            })

        results.append({
            "cookie": name,
            "secure": secure,
            "httponly": httponly,
            "samesite": samesite,
            "checks": checks
        })

    return results


def validate_cookies(cookies):
    """Validate cookie metadata while leaving absent optional flags unknown."""
    if not isinstance(cookies, list):
        raise ValueError("Evidence field 'cookies' must be a list.")
    for index, cookie in enumerate(cookies):
        prefix = f"Cookie at index {index}"
        if not isinstance(cookie, dict):
            raise ValueError(f"{prefix} must be an object.")
        if "name" not in cookie or not valid_text(cookie["name"]) or not cookie["name"].strip():
            raise ValueError(f"{prefix} requires a non-empty text field 'name'.")
        for field in ("secure", "httponly"):
            value = cookie.get(field)
            if value is not None and type(value) is not bool:
                raise ValueError(f"{prefix} field '{field}' must be a boolean or null.")
        samesite = cookie.get("samesite")
        if samesite is not None and not valid_text(samesite):
            raise ValueError(f"{prefix} field 'samesite' must be text or null.")
        path = cookie.get("path")
        if path is not None and not valid_text(path):
            raise ValueError(f"{prefix} field 'path' must be text or null.")
    return cookies


def main():
    import sys
    try:
        evidence = load_json_file(EVIDENCE_FILE, "Cookie evidence")
        if not isinstance(evidence, dict):
            raise JSONInputError("Cookie evidence must be a JSON object.")

        results = analyze_cookies(evidence.get("cookies", []))
    except (JSONInputError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2

    print("\n===== COOKIE SECURITY ANALYSIS =====")
    print("Target:", evidence.get("url"))

    for cookie in results:
        print(f"\nCookie: {cookie['cookie']}")
        print("Secure:", cookie["secure"])
        print("HttpOnly:", cookie["httponly"])
        print("SameSite:", cookie["samesite"])

        if not cookie["checks"]:
            print("No review items detected.")

        for check in cookie["checks"]:
            print(f"[{check['severity']}] {check['issue']}")
            print("Note:", check["note"])

    print("\n===== ANALYSIS COMPLETE =====")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
