import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from agent.header_analyzer import (
    DEFAULT_EVIDENCE_FILE,
    DEFAULT_OUTPUT_FILE,
    EVIDENCE_FILE,
    analyze_headers,
    main,
)


BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_EVIDENCE = BASE_DIR / "evidence" / "sample_headers.json"


class HeaderAnalyzerEvidencePathTests(unittest.TestCase):
    def test_existing_defaults_remain_the_sample_fixture_and_header_report(self):
        self.assertEqual(EVIDENCE_FILE, DEFAULT_EVIDENCE_FILE)
        self.assertEqual(DEFAULT_EVIDENCE_FILE, SAMPLE_EVIDENCE)
        self.assertEqual(
            DEFAULT_OUTPUT_FILE,
            BASE_DIR / "reports" / "header_report.json",
        )

    def test_cli_arguments_accept_synthetic_evidence_and_custom_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            evidence_path = Path(temporary_directory) / "synthetic_headers.json"
            evidence_path.write_text(json.dumps({
                "url": "https://synthetic.example/login",
                "headers": {"Content-Security-Policy": "default-src 'self'"},
            }), encoding="utf-8")
            output_path = Path(temporary_directory) / "synthetic_report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                main(["--evidence", str(evidence_path), "--output", str(output_path)])

            report = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(report["target"], "https://synthetic.example/login")
            statuses = {item["header"]: item["status"] for item in report["findings"]}
            self.assertEqual(statuses["content-security-policy"], "PRESENT")

    def test_sample_fixture_is_synthetic_and_analyzes_deterministically(self):
        sample = {
            "url": "https://synthetic.example",
            "headers": {"Strict-Transport-Security": "max-age=31536000"},
        }
        sample_hsts = next(
            item for item in analyze_headers(sample)
            if item["header"] == "strict-transport-security"
        )
        self.assertEqual(sample_hsts["status"], "PRESENT")


if __name__ == "__main__":
    unittest.main()
