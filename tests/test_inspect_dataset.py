"""
Unit tests for the Dataset Inspection Module.

Uses a small, synthetic fixture that clearly simulates CICIDS2017 edge cases
(whitespace in headers, inf/-inf, nulls, duplicates, label discovery).
This is purely synthetic test data, clearly distinguished from real CICIDS2017 captures.
"""

import os
import tempfile
import unittest
from pathlib import Path
from src.data.inspect_dataset import DatasetInspector


class TestDatasetInspector(unittest.TestCase):
    """Test suite verifying DatasetInspector diagnostics on synthetic sample data."""

    def setUp(self):
        """Create a temporary synthetic CSV fixture mimicking CICIDS2017 quirks."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_csv_path = Path(self.temp_dir.name) / "synthetic_cicids_sample_fixture.csv"

        # Note the leading whitespace in column names (' Label', ' Flow Bytes/s')
        # and typical CICIDS2017 anomalies (Infinity, -Infinity, NaN, duplicates)
        sample_csv_content = (
            " Flow Duration, Flow Bytes/s, Total Fwd Packets, Label\n"
            "120,500.5,10,BENIGN\n"
            "250,Infinity,5,DDoS\n"
            "300,-Infinity,8,PortScan\n"
            "150,,12,BENIGN\n"                     # Missing Flow Bytes/s
            "400,200.0,20,DDoS\n"
            "120,500.5,10,BENIGN\n"                 # Duplicate row
            "180,600.2,15,BENIGN\n"
            "90,310.0,4,PortScan\n"
            "520,1200.0,30,DDoS\n"
            "210,450.0,14,BENIGN\n"
        )

        with open(self.test_csv_path, "w", encoding="utf-8") as f:
            f.write(sample_csv_content)

        self.inspector = DatasetInspector(str(self.test_csv_path))

    def tearDown(self):
        """Clean up temporary directory and fixture."""
        self.temp_dir.cleanup()

    def test_dynamic_label_column_discovery(self):
        """Verify dynamic detection of ' Label' despite leading whitespace."""
        report = self.inspector.inspect()
        self.assertEqual(report["target_column"], " Label")

    def test_shape_and_counts(self):
        """Verify row and column counts on the synthetic fixture."""
        report = self.inspector.inspect()
        self.assertEqual(report["rows_inspected"], 10)
        self.assertEqual(report["columns_count"], 4)

    def test_whitespace_column_detection(self):
        """Verify detection of columns with leading/trailing whitespaces."""
        report = self.inspector.inspect()
        self.assertIn(" Label", report["columns_with_whitespace"])
        self.assertIn(" Flow Duration", report["columns_with_whitespace"])

    def test_infinity_detection(self):
        """Verify positive and negative infinity values are correctly flagged."""
        report = self.inspector.inspect()
        self.assertEqual(report["total_positive_infinities"], 1)
        self.assertIn(" Flow Bytes/s", report["columns_with_pos_inf"])
        self.assertEqual(report["total_negative_infinities"], 1)
        self.assertIn(" Flow Bytes/s", report["columns_with_neg_inf"])

    def test_missing_values_detection(self):
        """Verify detection of empty/NaN cells."""
        report = self.inspector.inspect()
        self.assertEqual(report["total_null_cells"], 1)
        self.assertIn(" Flow Bytes/s", report["columns_with_nulls"])

    def test_duplicate_rows_detection(self):
        """Verify detection of duplicated records."""
        report = self.inspector.inspect()
        self.assertEqual(report["duplicate_rows"], 1)

    def test_label_distribution(self):
        """Verify label breakdown and percentages calculation."""
        report = self.inspector.inspect()
        dist = report["label_distribution"]
        self.assertIn("BENIGN", dist)
        self.assertIn("DDoS", dist)
        self.assertIn("PortScan", dist)
        self.assertEqual(dist["BENIGN"]["count"], 5)
        self.assertEqual(dist["DDoS"]["count"], 3)
        self.assertEqual(dist["PortScan"]["count"], 2)
        self.assertEqual(dist["BENIGN"]["percentage"], 50.0)

    def test_sampling_limit(self):
        """Verify nrows parameter correctly limits inspection to sample size."""
        report = self.inspector.inspect(nrows=5)
        self.assertEqual(report["rows_inspected"], 5)


if __name__ == "__main__":
    unittest.main()
