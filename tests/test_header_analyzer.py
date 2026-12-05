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
    load_evidence,
    main,
)


BASE_DIR = Path(__file__).resolve().parent.parent
PACO_EVIDENCE = BASE_DIR / "evidence" / "paco_login_headers.json"
SAMPLE_EVIDENCE = BASE_DIR / "evidence" / "sample_headers.json"


class HeaderAnalyzerEvidencePathTests(unittest.TestCase):
    def test_existing_defaults_remain_the_sample_fixture_and_header_report(self):
        self.assertEqual(EVIDENCE_FILE, DEFAULT_EVIDENCE_FILE)
        self.assertEqual(DEFAULT_EVIDENCE_FILE, SAMPLE_EVIDENCE)
        self.assertEqual(
            DEFAULT_OUTPUT_FILE,
            BASE_DIR / "reports" / "header_report.json",
        )

    def test_paco_cli_arguments_use_only_paco_evidence_and_custom_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "paco_headers.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                main(["--evidence", str(PACO_EVIDENCE), "--output", str(output_path)])

            report = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(report["target"], "https://paco.kalasalingam.ac.in/login")
            self.assertNotIn("example.test", json.dumps(report))
            statuses = {item["header"]: item["status"] for item in report["findings"]}
            self.assertEqual(statuses["strict-transport-security"], "MISSING")

    def test_sample_fixture_stays_separate_from_paco_evidence(self):
        sample = load_evidence(SAMPLE_EVIDENCE)
        paco = load_evidence(PACO_EVIDENCE)

        self.assertEqual(sample["url"], "https://example.test")
        self.assertEqual(paco["url"], "https://paco.kalasalingam.ac.in/login")
        sample_hsts = next(
            item for item in analyze_headers(sample)
            if item["header"] == "strict-transport-security"
        )
        paco_hsts = next(
            item for item in analyze_headers(paco)
            if item["header"] == "strict-transport-security"
        )
        self.assertEqual(sample_hsts["status"], "PRESENT")
        self.assertEqual(paco_hsts["status"], "MISSING")


if __name__ == "__main__":
    unittest.main()
