"""
Unit tests for the Detection Preprocessing Pipeline.

Tests:
- Column-name normalization (whitespace stripping)
- Label normalization (resolving Web Attack en-dash and encoding issues)
- Missing-value handling (imputation)
- Infinity handling (positive/negative infinity replacement)
- Duplicate handling and conflicting label resolution
- Feature/target separation
- Leakage prevention (imputer fits only on training split)
- Reproducibility of train/test splitting (fixed random_state)
- Numeric feature validation (all model features numeric)
"""

import unittest
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from src.data.detection_preprocessor import DetectionPreprocessor


class TestDetectionPreprocessor(unittest.TestCase):
    """Test suite for detection preprocessing operations."""

    def setUp(self):
        """Build synthetic test data with edge cases."""
        from pathlib import Path
        self.preprocessor = DetectionPreprocessor(
            raw_data_dir=Path("."),
            processed_output_dir=Path("."),
            models_dir=Path("."),
            test_size=0.2,
            random_state=42
        )

    def test_column_name_normalization(self):
        """Test leading/trailing whitespace removal from column names."""
        df = pd.DataFrame({
            " Flow Duration ": [100, 200],
            " Total Fwd Packets": [5, 10],
            "Label ": ["BENIGN", "DDoS"]
        })
        normalized = self.preprocessor.normalize_column_names(df)
        self.assertListEqual(list(normalized.columns), ["Flow Duration", "Total Fwd Packets", "Label"])

    def test_label_normalization(self):
        """Test label cleaning including Web Attack en-dash and encoding artifacts."""
        self.assertEqual(self.preprocessor.normalize_label_string("BENIGN"), "BENIGN")
        self.assertEqual(self.preprocessor.normalize_label_string("DDoS"), "DDoS")
        self.assertEqual(self.preprocessor.normalize_label_string("Web Attack \ufffd Brute Force"), "Web Attack - Brute Force")
        self.assertEqual(self.preprocessor.normalize_label_string("Web Attack \x96 XSS"), "Web Attack - XSS")
        self.assertEqual(self.preprocessor.normalize_label_string("Web Attack \ufffd Sql Injection"), "Web Attack - SQL Injection")
        self.assertEqual(self.preprocessor.normalize_label_string(np.nan), "MISSING")

    def test_duplicate_and_conflict_resolution(self):
        """Test that conflicting feature vectors are dropped and exact duplicates deduplicated."""
        df = pd.DataFrame({
            "f1": [1.0, 1.0, 2.0, 2.0, 3.0],
            "f2": [10.0, 10.0, 20.0, 20.0, 30.0],
            "Label": ["BENIGN", "DDoS", "PortScan", "PortScan", "BENIGN"]
            # Row 0 and 1 have identical features [1.0, 10.0] but conflicting labels ("BENIGN" vs "DDoS")
            # Row 2 and 3 are exact duplicates (identical features [2.0, 20.0] and identical label "PortScan")
            # Row 4 is unique [3.0, 30.0]
        })

        clean_df, stats = self.preprocessor.resolve_duplicates_and_conflicts(
            df=df,
            feature_cols=["f1", "f2"],
            label_col="Label"
        )

        # Conflicting rows (rows 0 and 1) must be dropped
        self.assertEqual(stats["conflicting_rows_dropped"], 2)
        # Exact duplicate row (row 3) must be dropped
        self.assertEqual(stats["exact_duplicate_rows_dropped"], 1)
        # Retained: 1 copy of PortScan, 1 copy of unique BENIGN = 2 rows
        self.assertEqual(len(clean_df), 2)
        self.assertNotIn("DDoS", clean_df["Label"].values)
        self.assertIn("PortScan", clean_df["Label"].values)
        self.assertIn("BENIGN", clean_df["Label"].values)

    def test_infinity_and_missing_handling(self):
        """Test replacement of infinities with NaN and median imputation."""
        X_train = pd.DataFrame({
            "f1": [10.0, 20.0, np.inf, 40.0],
            "f2": [1.0, -np.inf, np.nan, 4.0],
            "f_const": [5.0, 5.0, 5.0, 5.0]  # Zero-variance constant column
        })

        X_train_processed = self.preprocessor.fit_training_transformers(X_train)

        # Constant column should be dropped
        self.assertNotIn("f_const", X_train_processed.columns)
        self.assertIn("f_const", self.preprocessor.removed_constant_cols)

        # No nulls or infinities should remain
        self.assertEqual(X_train_processed.isna().sum().sum(), 0)
        self.assertFalse(np.isinf(X_train_processed.values).any())

    def test_data_leakage_prevention(self):
        """Verify transformers are fitted strictly on training data and not test data."""
        X_train = pd.DataFrame({
            "f1": [10.0, 20.0, 30.0, 40.0],  # Median = 25.0
            "f2": [1.0, 2.0, 3.0, 4.0]        # Median = 2.5
        })
        X_test = pd.DataFrame({
            "f1": [100.0, np.nan],            # NaN should receive X_train median (25.0), NOT X_test median (100.0)
            "f2": [np.inf, 2.0]               # Inf should receive X_train median (2.5)
        })

        self.preprocessor.fit_training_transformers(X_train)
        X_test_processed = self.preprocessor.transform_test_data(X_test)

        # Value imputed in X_test for f1 must equal X_train median (25.0)
        self.assertEqual(X_test_processed.loc[1, "f1"], 25.0)
        # Value imputed in X_test for f2 must equal X_train median (2.5)
        self.assertEqual(X_test_processed.loc[0, "f2"], 2.5)

    def test_reproducibility_of_splitting(self):
        """Verify train/test split generates identical indices with same random_state."""
        X = pd.DataFrame({"f1": range(100), "f2": range(100, 200)})
        y = pd.Series(["A"] * 50 + ["B"] * 50)

        X_tr1, X_te1, y_tr1, y_te1 = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
        X_tr2, X_te2, y_tr2, y_te2 = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

        pd.testing.assert_frame_equal(X_tr1, X_tr2)
        pd.testing.assert_frame_equal(X_te1, X_te2)
        pd.testing.assert_series_equal(y_tr1, y_tr2)

    def test_numeric_feature_validation(self):
        """Verify all final processed features are strictly numeric."""
        X_train = pd.DataFrame({
            "num1": [1, 2, 3],
            "num2": [1.5, 2.5, 3.5]
        })
        X_proc = self.preprocessor.fit_training_transformers(X_train)
        for col in X_proc.columns:
            self.assertTrue(np.issubdtype(X_proc[col].dtype, np.number))


if __name__ == "__main__":
    unittest.main()
