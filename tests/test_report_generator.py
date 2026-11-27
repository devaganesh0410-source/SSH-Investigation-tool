import unittest
import os
import tempfile
import json

from src.report_generator import (
    generate_json_report,
    generate_html_report,
    generate_pdf_report,
)


class TestReportGenerator(unittest.TestCase):

    def test_json_report_generation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            original_dir = os.getcwd()
            os.chdir(temp_dir)
            try:
                generate_json_report(
                    [],
                    [],
                    {"risk_score": 0, "risk_level": "LOW", "reasons": []},
                    "test_hash",
                )
                self.assertTrue(os.path.exists("reports/investigation_report.json"))
                with open("reports/investigation_report.json", "r", encoding="utf-8") as file:
                    data = json.load(file)
                self.assertIn("executive_summary", data)
                self.assertIn("parsing_statistics", data)
                self.assertIn("conclusion", data)
            finally:
                os.chdir(original_dir)

    def test_html_report_generation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            original_dir = os.getcwd()
            os.chdir(temp_dir)
            try:
                generate_html_report(
                    [],
                    [],
                    {"risk_score": 0, "risk_level": "LOW", "reasons": []},
                    "test_hash",
                )
                self.assertTrue(os.path.exists("reports/investigation_report.html"))
            finally:
                os.chdir(original_dir)

    def test_pdf_report_generation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = os.path.join(temp_dir, "report.pdf")
            generate_pdf_report(
                [{"evidence_reference": "Line 1", "timestamp": "Oct 31 10:15:21", "event_type": "FAILED_LOGIN", "username": "root", "source_ip": "192.0.2.1", "confidence": "HIGH"}],
                [],
                {"risk_score": 25, "risk_level": "MEDIUM", "reasons": ["Repeated failures"], "factors": []},
                "a" * 64,
                log_file="auth.log",
                integrity_status="BASELINE CREATED",
                techniques=[],
                report_id="inv-test-1234",
                output_path=pdf_path,
            )
            self.assertTrue(os.path.exists(pdf_path))
            with open(pdf_path, "rb") as fh:
                header = fh.read(8)
            self.assertTrue(header.startswith(b"%PDF-1.4"))


if __name__ == "__main__":
    unittest.main()
