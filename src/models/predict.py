"""
Inference Engine for Network Attack Detection and Classification.
Loads trained multi-class models, label encoders, feature manifests, and imputers.
Applies consistent preprocessing (infinity replacement, median imputation) and delivers
predictions, class names, and probability distributions for observed network flows.
"""

from typing import Dict, Any, List, Union, Optional
from pathlib import Path
import json
import joblib
import numpy as np
import pandas as pd


class DetectionPredictor:
    """Production inference wrapper for network attack flow detection and classification."""

    def __init__(
        self,
        model_path: Union[str, Path],
        label_encoder_path: Optional[Union[str, Path]] = None,
        feature_manifest_path: Optional[Union[str, Path]] = None,
        imputer_path: Optional[Union[str, Path]] = None,
        metadata_path: Optional[Union[str, Path]] = None
    ):
        self.model_path = Path(model_path)
        self.model = None
        self.label_encoder = None
        self.imputer = None
        self.class_names: List[str] = []
        self.expected_features: List[str] = []
        self.metadata: Dict[str, Any] = {}

        self._load_model()
        self._load_artifacts(label_encoder_path, feature_manifest_path, imputer_path, metadata_path)

    def _load_model(self):
        """Load trained model weights from disk."""
        if not self.model_path.exists():
            raise FileNotFoundError(f"Model file not found: {self.model_path}")
        self.model = joblib.load(self.model_path)

    def _load_artifacts(
        self,
        label_encoder_path: Optional[Union[str, Path]],
        feature_manifest_path: Optional[Union[str, Path]],
        imputer_path: Optional[Union[str, Path]],
        metadata_path: Optional[Union[str, Path]]
    ):
        """Resolve and load associated metadata, label encoder, feature manifests, and imputers."""
        # 1. Load label encoder
        if label_encoder_path is not None:
            le_path = Path(label_encoder_path)
        else:
            candidates = [
                self.model_path.parent / "detection_label_encoder.joblib",
                Path("models/saved_models/detection/detection_label_encoder.joblib"),
                Path("models/saved_models/detection_label_encoder.joblib")
            ]
            le_path = next((c for c in candidates if c.exists()), None)

        if le_path and le_path.exists():
            self.label_encoder = joblib.load(le_path)
            self.class_names = list(self.label_encoder.classes_)

        # 2. Load feature manifest
        if feature_manifest_path is not None:
            fm_path = Path(feature_manifest_path)
        else:
            candidates = [
                self.model_path.parent / "detection_features.json",
                Path("models/saved_models/detection/detection_features.json"),
                Path("models/saved_models/detection_features.json")
            ]
            fm_path = next((c for c in candidates if c.exists()), None)

        if fm_path and fm_path.exists():
            with open(fm_path, "r", encoding="utf-8") as f:
                manifest_data = json.load(f)
                if isinstance(manifest_data, dict) and "features" in manifest_data:
                    self.expected_features = manifest_data["features"]
                elif isinstance(manifest_data, list):
                    self.expected_features = manifest_data

        # 3. Load training-fitted imputer
        if imputer_path is not None:
            imp_path = Path(imputer_path)
        else:
            candidates = [
                self.model_path.parent / "detection_imputer.joblib",
                Path("models/saved_models/detection/detection_imputer.joblib"),
                Path("models/saved_models/detection_imputer.joblib")
            ]
            imp_path = next((c for c in candidates if c.exists()), None)

        if imp_path and imp_path.exists():
            self.imputer = joblib.load(imp_path)

        # 4. Load metadata
        if metadata_path is not None:
            m_path = Path(metadata_path)
        else:
            candidates = [
                self.model_path.parent / "detection_model_metadata.json",
                Path("models/saved_models/detection/detection_model_metadata.json")
            ]
            m_path = next((c for c in candidates if c.exists()), None)

        if m_path and m_path.exists():
            with open(m_path, "r", encoding="utf-8") as f:
                self.metadata = json.load(f)
                if not self.class_names and "class_names" in self.metadata:
                    self.class_names = self.metadata["class_names"]
                if not self.expected_features and "features" in self.metadata:
                    self.expected_features = self.metadata["features"]

    def _validate_and_format_input(self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]]) -> np.ndarray:
        """
        Validate input feature count, names, shape, and apply trained preprocessing:
        - Reorders supplied DataFrame/dict features according to the 70-feature manifest.
        - Rejects inputs missing required feature columns.
        - Ignores unsupported extra columns in DataFrame inputs.
        - Converts positive and negative infinity to NaN.
        - Imputes missing/NaN values using the pre-fitted training median imputer.
        - Verifies all features are finite before passing to the classifier.
        """
        if isinstance(X, dict):
            if not self.expected_features:
                raise ValueError("Expected features list required for dictionary input.")
            missing = [f for f in self.expected_features if f not in X]
            if missing:
                raise ValueError(f"Input dictionary missing {len(missing)} required features: {missing[:5]}...")
            row = [X[col] for col in self.expected_features]
            X_arr = np.array([row], dtype=np.float32)

        elif isinstance(X, pd.DataFrame):
            if self.expected_features:
                missing = [col for col in self.expected_features if col not in X.columns]
                if missing:
                    raise ValueError(f"Input DataFrame missing {len(missing)} required features: {missing[:5]}...")
                # Reorder columns to match manifest; extra columns not in expected_features are ignored
                X_ordered = X[self.expected_features]
            else:
                X_ordered = X
            X_arr = X_ordered.to_numpy(dtype=np.float32)

        else:
            X_arr = np.asarray(X, dtype=np.float32)
            if X_arr.ndim == 1:
                X_arr = X_arr.reshape(1, -1)

            if self.expected_features and X_arr.shape[1] != len(self.expected_features):
                raise ValueError(
                    f"Feature dimension mismatch: expected {len(self.expected_features)} columns, "
                    f"got {X_arr.shape[1]} columns."
                )

        # 1. Convert positive and negative infinity to NaN
        if np.isinf(X_arr).any():
            X_arr = np.where(np.isinf(X_arr), np.nan, X_arr)

        # 2. Impute missing/NaN values using the training-fitted median imputer
        if np.isnan(X_arr).any():
            if self.imputer is not None:
                # Wrap with expected feature names to align cleanly with fitted imputer
                X_df_to_impute = pd.DataFrame(X_arr, columns=self.expected_features)
                X_arr = self.imputer.transform(X_df_to_impute).astype(np.float32)
            else:
                raise ValueError("Input contains missing/NaN values but no imputer is available.")

        # 3. Verify all values are finite after preprocessing
        if not np.isfinite(X_arr).all():
            raise ValueError("Non-finite values remain after preprocessing.")

        return X_arr

    def predict(self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]], decode: bool = False) -> np.ndarray:
        """
        Classifies network flows into class indices or decoded attack labels.

        Args:
            X: Flow features as DataFrame, array, or dictionary.
            decode: If True and label encoder / class_names exist, returns string attack names.

        Returns:
            Array of predicted class indices or decoded attack names.
        """
        X_arr = self._validate_and_format_input(X)
        preds = self.model.predict(X_arr)

        if decode:
            if self.label_encoder is not None:
                return self.label_encoder.inverse_transform(preds)
            elif self.class_names:
                return np.array([self.class_names[idx] for idx in preds])
        return preds

    def predict_proba(self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]]) -> np.ndarray:
        """Computes class probability distribution for input flows."""
        X_arr = self._validate_and_format_input(X)
        if not hasattr(self.model, "predict_proba"):
            raise AttributeError(f"Underlying model {type(self.model)} does not support predict_proba.")
        return self.model.predict_proba(X_arr)

    def predict_single(self, flow_features: Dict[str, Any]) -> Dict[str, Any]:
        """Classifies a single network flow record and returns structured prediction details."""
        X_arr = self._validate_and_format_input(flow_features)
        pred_idx = int(self.model.predict(X_arr)[0])
        pred_label = self.class_names[pred_idx] if self.class_names else f"Class_{pred_idx}"

        result = {
            "predicted_class_index": pred_idx,
            "predicted_label": pred_label,
            "is_attack": bool(pred_label != "BENIGN" if self.class_names else pred_idx != 0)
        }

        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(X_arr)[0]
            confidence = float(proba[pred_idx])
            result["confidence"] = round(confidence, 4)
            if self.class_names and len(proba) == len(self.class_names):
                result["class_probabilities"] = {
                    name: round(float(proba[i]), 4) for i, name in enumerate(self.class_names)
                }

        return result
