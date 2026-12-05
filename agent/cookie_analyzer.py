
import json
from pathlib import Path

EVIDENCE_FILE = (
    Path(__file__).parent.parent
    / "evidence"
    / "paco_login_headers.json"
)


def analyze_cookies(cookies):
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

        if not samesite:
            checks.append({
                "issue": "SameSite attribute not detected",
                "severity": "REVIEW",
                "note": "Review cross-site request and CSRF protections."
            })

        results.append({
            "cookie": name,
            "secure": secure,
            "httponly": httponly,
            "samesite": samesite,
            "checks": checks
        })

    return results


def main():
    with EVIDENCE_FILE.open("r", encoding="utf-8") as file:
        evidence = json.load(file)

    results = analyze_cookies(evidence.get("cookies", []))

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


if __name__ == "__main__":
    main()
