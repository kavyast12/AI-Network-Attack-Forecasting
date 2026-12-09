"""
Unit tests for Machine Learning Detection models (Random Forest).
Tests training evaluation functions, inference wrappers, preprocessing readiness
(NaN/Inf handling, column reordering, imputer integration), feature validation,
and label decoding across the 15 network attack classes.
"""

import unittest
from pathlib import Path
import json
import numpy as np
import pandas as pd

from src.models.evaluate import evaluate_detection_predictions
from src.models.predict import DetectionPredictor


class TestDetectionModels(unittest.TestCase):
    """Test suite for detection model inference, metrics calculation, and artifacts."""

    @classmethod
    def setUpClass(cls):
        cls.models_dir = Path("models/saved_models/detection")
        cls.model_path = cls.models_dir / "detection_random_forest.joblib"
        cls.meta_path = cls.models_dir / "detection_model_metadata.json"
        cls.features_path = cls.models_dir / "detection_features.json"
        cls.encoder_path = cls.models_dir / "detection_label_encoder.joblib"
        cls.imputer_path = cls.models_dir / "detection_imputer.joblib"

    def test_evaluate_detection_predictions_synthetic(self):
        """Test detection metric calculation logic on deterministic synthetic arrays."""
        y_true = np.array([0, 0, 1, 1, 2, 2])
        y_pred = np.array([0, 1, 1, 1, 2, 0])
        class_names = ["BENIGN", "Bot", "DDoS"]

        metrics = evaluate_detection_predictions(y_true, y_pred, class_names=class_names)
        self.assertEqual(metrics["n_samples"], 6)
        self.assertEqual(metrics["n_classes"], 3)
        self.assertAlmostEqual(metrics["accuracy"], 4 / 6, places=4)
        self.assertIn("BENIGN", metrics["class_wise_metrics"])
        self.assertIn("Bot", metrics["class_wise_metrics"])
        self.assertIn("DDoS", metrics["class_wise_metrics"])
        self.assertEqual(len(metrics["confusion_matrix"]), 3)

    def test_artifacts_exist_and_metadata_complete(self):
        """Verify saved detection model artifacts, metadata, and evaluation report exist."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        self.assertTrue(self.meta_path.exists(), "detection_model_metadata.json must exist.")
        self.assertTrue(
            (self.models_dir / "DETECTION_MODEL_EVALUATION.md").exists(),
            "DETECTION_MODEL_EVALUATION.md must exist."
        )
        self.assertTrue(self.imputer_path.exists(), "detection_imputer.joblib must exist.")

        with open(self.meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        self.assertEqual(meta["component"], "Network Attack Detection & Classification")
        self.assertEqual(meta["feature_count"], 70)
        self.assertEqual(meta["class_count"], 15)
        self.assertIn("RandomForest", meta["selected_model"])
        self.assertIn("final_test_evaluation", meta)

    def test_predictor_loading_and_attributes(self):
        """Test that DetectionPredictor initializes cleanly and inspects feature names, classes, and imputer."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(
            model_path=self.model_path,
            label_encoder_path=self.encoder_path,
            feature_manifest_path=self.features_path,
            imputer_path=self.imputer_path,
            metadata_path=self.meta_path
        )
        self.assertEqual(len(predictor.expected_features), 70)
        self.assertEqual(len(predictor.class_names), 15)
        self.assertIsNotNone(predictor.imputer, "Imputer must be loaded.")
        self.assertIn("BENIGN", predictor.class_names)
        self.assertIn("Heartbleed", predictor.class_names)
        self.assertIn("DDoS", predictor.class_names)

    def test_single_and_multiple_valid_flows(self):
        """Test inference on single and multiple clean valid flows."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: 0.0 for feat in predictor.expected_features}
        dummy_flow["Destination Port"] = 80.0

        # Single flow
        single_res = predictor.predict_single(dummy_flow)
        self.assertIn(single_res["predicted_label"], predictor.class_names)

        # Multiple flows (batch of 10)
        batch_df = pd.DataFrame([dummy_flow] * 10)
        batch_preds = predictor.predict(batch_df, decode=True)
        self.assertEqual(len(batch_preds), 10)
        self.assertTrue(all(p in predictor.class_names for p in batch_preds))

    def test_prediction_output_shape_and_types(self):
        """Test inference output shapes, integer predictions, and string label decoding."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_input = np.zeros((5, 70), dtype=np.float32)

        # Raw integer predictions
        int_preds = predictor.predict(dummy_input, decode=False)
        self.assertEqual(len(int_preds), 5)
        self.assertTrue(np.issubdtype(int_preds.dtype, np.integer))

        # Decoded string predictions
        str_preds = predictor.predict(dummy_input, decode=True)
        self.assertEqual(len(str_preds), 5)
        self.assertIsInstance(str_preds[0], str)
        self.assertIn(str_preds[0], predictor.class_names)

    def test_predict_proba_range_and_normalization(self):
        """Test class probability distribution properties."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_input = np.zeros((3, 70), dtype=np.float32)

        probas = predictor.predict_proba(dummy_input)
        self.assertEqual(probas.shape, (3, 15))
        self.assertTrue(np.all(probas >= 0.0) and np.all(probas <= 1.0))
        # Sum of probabilities across 15 classes must equal 1.0 for each row
        np.testing.assert_allclose(np.sum(probas, axis=1), 1.0, atol=1e-5)

    def test_predict_single_flow_dictionary(self):
        """Test single flow prediction with dictionary input."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: 0.0 for feat in predictor.expected_features}
        dummy_flow["Destination Port"] = 80.0
        dummy_flow["Flow Duration"] = 1500.0

        res = predictor.predict_single(dummy_flow)
        self.assertIn("predicted_class_index", res)
        self.assertIn("predicted_label", res)
        self.assertIn("is_attack", res)
        self.assertIn("confidence", res)
        self.assertIn("class_probabilities", res)
        self.assertEqual(len(res["class_probabilities"]), 15)

    def test_flow_containing_nan_values(self):
        """Test that inputs containing NaN are imputed via training-fitted median imputer and predict safely."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: 0.0 for feat in predictor.expected_features}
        dummy_flow["Destination Port"] = np.nan
        dummy_flow["Flow Duration"] = np.nan

        df_nan = pd.DataFrame([dummy_flow, dummy_flow])
        preds = predictor.predict(df_nan, decode=True)
        self.assertEqual(len(preds), 2)
        self.assertTrue(all(p in predictor.class_names for p in preds))

    def test_flow_containing_positive_and_negative_infinity(self):
        """Test that inputs containing +inf and -inf are converted to NaN, imputed, and predicted safely."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: 0.0 for feat in predictor.expected_features}
        dummy_flow["Flow Bytes/s"] = np.inf
        dummy_flow["Flow Packets/s"] = -np.inf

        df_inf = pd.DataFrame([dummy_flow])
        preds = predictor.predict(df_inf, decode=True)
        self.assertEqual(len(preds), 1)
        self.assertIn(preds[0], predictor.class_names)

    def test_shuffled_feature_order_in_dataframe(self):
        """Test that DataFrame with columns in reversed order produces identical predictions to ordered input."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: float(i) for i, feat in enumerate(predictor.expected_features)}

        df_ordered = pd.DataFrame([dummy_flow])
        shuffled_cols = list(reversed(predictor.expected_features))
        df_shuffled = df_ordered[shuffled_cols]

        preds_ordered = predictor.predict(df_ordered, decode=False)
        preds_shuffled = predictor.predict(df_shuffled, decode=False)
        np.testing.assert_array_equal(preds_ordered, preds_shuffled)

    def test_extra_columns_in_dataframe_ignored(self):
        """Test that unsupported extra columns are safely ignored without altering predictions."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: float(i) for i, feat in enumerate(predictor.expected_features)}

        df_clean = pd.DataFrame([dummy_flow])
        df_extra = df_clean.copy()
        df_extra["extra_column_1"] = 999.99
        df_extra["Bwd PSH Flags"] = 0.0  # dropped constant feature from raw dataset

        preds_clean = predictor.predict(df_clean, decode=False)
        preds_extra = predictor.predict(df_extra, decode=False)
        np.testing.assert_array_equal(preds_clean, preds_extra)

    def test_missing_required_feature_column_error(self):
        """Test that DataFrame missing expected column names raises ValueError."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        dummy_flow = {feat: 0.0 for feat in predictor.expected_features}
        del dummy_flow[predictor.expected_features[0]]

        df_missing = pd.DataFrame([dummy_flow])
        with self.assertRaises(ValueError):
            predictor.predict(df_missing)

    def test_missing_required_feature_in_dict_error(self):
        """Test that input dictionary missing required features raises ValueError."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        incomplete_dict = {"Destination Port": 80.0}

        with self.assertRaises(ValueError):
            predictor.predict_single(incomplete_dict)

    def test_feature_dimension_validation_error(self):
        """Test that invalid array feature counts raise informative ValueError."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        wrong_input_69 = np.zeros((2, 69), dtype=np.float32)
        wrong_input_71 = np.zeros((2, 71), dtype=np.float32)

        with self.assertRaises(ValueError):
            predictor.predict(wrong_input_69)

        with self.assertRaises(ValueError):
            predictor.predict(wrong_input_71)

    def test_prediction_order_preservation(self):
        """Test that batch inference preserves exact row-wise order between inputs and outputs."""
        if not self.model_path.exists():
            self.skipTest("Detection model artifact not yet generated.")

        predictor = DetectionPredictor(model_path=self.model_path)
        flow_1 = {feat: 0.0 for feat in predictor.expected_features}
        flow_2 = {feat: 0.0 for feat in predictor.expected_features}
        flow_2["Destination Port"] = 21.0
        flow_3 = {feat: 0.0 for feat in predictor.expected_features}
        flow_3["Destination Port"] = 80.0
        flow_3["Flow Duration"] = 500000.0

        p1 = predictor.predict_single(flow_1)["predicted_label"]
        p2 = predictor.predict_single(flow_2)["predicted_label"]
        p3 = predictor.predict_single(flow_3)["predicted_label"]

        df_batch = pd.DataFrame([flow_1, flow_2, flow_3])
        batch_preds = predictor.predict(df_batch, decode=True)

        self.assertEqual(batch_preds[0], p1)
        self.assertEqual(batch_preds[1], p2)
        self.assertEqual(batch_preds[2], p3)


if __name__ == "__main__":
    unittest.main()
