import unittest
import os
import tempfile

from src.evidence_integrity import check_file_integrity, verify_evidence_integrity


class TestEvidenceIntegrity(unittest.TestCase):

    def test_baseline_creation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_file = os.path.join(temp_dir, "test.log")
            with open(log_file, "w", encoding="utf-8") as file:
                file.write("SSH login failed")

            result = check_file_integrity(log_file, baseline_dir=temp_dir)
            self.assertEqual(result[1], "BASELINE CREATED")

    def test_integrity_verified(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_file = os.path.join(temp_dir, "test.log")
            with open(log_file, "w", encoding="utf-8") as file:
                file.write("SSH login failed")

            check_file_integrity(log_file, baseline_dir=temp_dir)
            result = check_file_integrity(log_file, baseline_dir=temp_dir)
            self.assertEqual(result[1], "INTEGRITY VERIFIED")

    def test_integrity_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_file = os.path.join(temp_dir, "test.log")
            with open(log_file, "w", encoding="utf-8") as file:
                file.write("SSH login failed")

            check_file_integrity(log_file, baseline_dir=temp_dir)
            with open(log_file, "a", encoding="utf-8") as file:
                file.write(" New suspicious activity")

            result = check_file_integrity(log_file, baseline_dir=temp_dir)
            self.assertEqual(result[1], "INTEGRITY CHECK FAILED")

    def test_structured_integrity_metadata_and_limitations(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            info = verify_evidence_integrity(
                raw_bytes=b"sample auth log content",
                source_label="auth_test.log",
                baseline_dir=temp_dir,
            )
            self.assertEqual(info["algorithm"], "SHA-256")
            self.assertEqual(len(info["sha256_hash"]), 64)
            self.assertEqual(info["integrity_status"], "BASELINE CREATED")
            self.assertTrue(len(info["limitations"]) >= 2)


if __name__ == "__main__":
    unittest.main()
