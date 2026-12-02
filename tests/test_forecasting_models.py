"""
Unit tests for forecasting model training, inference, and threshold selection.

Tests:
1. Model artifact loading via ForecastingPredictor.
2. Feature count (29) and strict feature ordering.
3. Prediction output shape on batch inputs.
4. Binary prediction values (strictly {0, 1}).
5. Probability output range ([0.0, 1.0]).
6. Threshold impact (lower threshold monotonically increases or maintains positive predictions).
7. Inference reproducibility (deterministic predictions).
8. Strict isolation: Test split was never used during training or threshold tuning.
"""

import unittest
from pathlib import Path
import json
import numpy as np
import pandas as pd

from src.forecasting.predict import ForecastingPredictor
from src.forecasting.evaluate import evaluate_predictions, analyze_probability_thresholds


class TestForecastingModels(unittest.TestCase):
    """Test suite for forecasting model loading, inference, and threshold handling."""

    def setUp(self):
        """Initialize predictor with saved best forecasting model."""
        self.models_dir = Path("models/saved_models/forecasting")
        self.data_dir = Path("data/processed/forecasting")

        self.model_path = self.models_dir / "best_forecasting_model.joblib"
        self.metadata_path = self.models_dir / "forecasting_model_metadata.json"

        self.assertTrue(self.model_path.exists(), "best_forecasting_model.joblib must exist.")
        self.assertTrue(self.metadata_path.exists(), "forecasting_model_metadata.json must exist.")

        self.predictor = ForecastingPredictor(
            model_path=self.model_path,
            metadata_path=self.metadata_path
        )

        # Load a small validation slice for inference tests
        self.X_val = pd.read_csv(self.data_dir / "X_validation.csv").head(20)

    def test_model_loading(self):
        """Test model and metadata are loaded properly into predictor."""
        self.assertIsNotNone(self.predictor.model)
        self.assertGreater(len(self.predictor.expected_features), 0)
        self.assertIn("selected_threshold", self.predictor.metadata)
        self.assertGreater(self.predictor.threshold, 0.0)
        self.assertLess(self.predictor.threshold, 1.0)

    def test_feature_count_and_ordering(self):
        """Test expected features have exactly 29 columns matching training dataset."""
        train_cols = list(pd.read_csv(self.data_dir / "X_train.csv", nrows=1).columns)
        self.assertEqual(len(self.predictor.expected_features), 29)
        self.assertEqual(self.predictor.expected_features, train_cols)

    def test_prediction_output_shape(self):
        """Test predictions match input batch length."""
        preds = self.predictor.predict(self.X_val)
        probs = self.predictor.predict_proba(self.X_val)

        self.assertEqual(len(preds), len(self.X_val))
        self.assertEqual(preds.shape, (len(self.X_val),))
        self.assertEqual(probs.shape, (len(self.X_val),))

    def test_binary_prediction_values(self):
        """Test prediction values are strictly binary integers {0, 1}."""
        preds = self.predictor.predict(self.X_val)
        unique_vals = set(np.unique(preds))
        self.assertTrue(unique_vals.issubset({0, 1}), f"Non-binary predictions: {unique_vals}")

    def test_probability_output_range(self):
        """Test predicted probabilities lie strictly in [0.0, 1.0]."""
        probs = self.predictor.predict_proba(self.X_val)
        self.assertTrue(np.all(probs >= 0.0), "Probabilities must be >= 0.0")
        self.assertTrue(np.all(probs <= 1.0), "Probabilities must be <= 1.0")

    def test_threshold_effect(self):
        """Test that lowering the threshold monotonically increases or maintains positive calls."""
        preds_high = self.predictor.predict(self.X_val, threshold=0.8)
        preds_med = self.predictor.predict(self.X_val, threshold=0.5)
        preds_low = self.predictor.predict(self.X_val, threshold=0.1)

        pos_high = np.sum(preds_high == 1)
        pos_med = np.sum(preds_med == 1)
        pos_low = np.sum(preds_low == 1)

        self.assertLessEqual(pos_high, pos_med, "Threshold 0.8 should have <= positive calls than 0.5")
        self.assertLessEqual(pos_med, pos_low, "Threshold 0.5 should have <= positive calls than 0.1")

    def test_reproducibility(self):
        """Test repeated inference produces identical results."""
        preds1 = self.predictor.predict(self.X_val)
        preds2 = self.predictor.predict(self.X_val)
        probs1 = self.predictor.predict_proba(self.X_val)
        probs2 = self.predictor.predict_proba(self.X_val)

        np.testing.assert_array_equal(preds1, preds2)
        np.testing.assert_array_almost_equal(probs1, probs2)

    def test_no_accidental_test_set_use(self):
        """Verify model metadata confirms test split was preserved and never fitted."""
        with open(self.metadata_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        self.assertEqual(meta["training_samples"], 1466)
        self.assertEqual(meta["validation_samples"], 480)
        self.assertEqual(meta["test_samples_preserved_untouched"], 475)
        self.assertNotIn("test_evaluation", meta, "Test evaluation must not exist in Phase 4.1 metadata.")

    def test_evaluate_predictions_function(self):
        """Test evaluate_predictions metric calculation with synthetic targets."""
        y_true = np.array([0, 1, 0, 1, 1])
        y_pred = np.array([0, 1, 0, 0, 1])
        y_prob = np.array([0.1, 0.9, 0.2, 0.4, 0.8])

        metrics = evaluate_predictions(y_true, y_pred, y_prob)

        self.assertAlmostEqual(metrics["accuracy"], 0.8)
        self.assertAlmostEqual(metrics["precision"], 1.0)
        self.assertAlmostEqual(metrics["recall"], 2 / 3)
        self.assertIsNotNone(metrics["roc_auc"])
        self.assertIsNotNone(metrics["pr_auc"])

    def test_final_test_evaluation_artifacts(self):
        """Test that final test evaluation artifacts exist and adhere to frozen configuration."""
        eval_json_path = self.models_dir / "final_test_evaluation.json"
        eval_md_path = self.models_dir / "FINAL_TEST_EVALUATION.md"

        self.assertTrue(eval_json_path.exists(), "final_test_evaluation.json must exist.")
        self.assertTrue(eval_md_path.exists(), "FINAL_TEST_EVALUATION.md must exist.")

        with open(eval_json_path, "r", encoding="utf-8") as f:
            eval_data = json.load(f)

        self.assertEqual(eval_data["frozen_configuration"]["frozen_threshold"], 0.12)
        self.assertEqual(eval_data["test_dataset"]["total_samples"], 475)
        self.assertEqual(eval_data["test_dataset"]["attack_windows"], 211)
        self.assertEqual(eval_data["test_dataset"]["benign_windows"], 264)
        self.assertEqual(eval_data["primary_test_metrics_at_selected_threshold_0_12"]["true_positives"], 121)


if __name__ == "__main__":
    unittest.main()
