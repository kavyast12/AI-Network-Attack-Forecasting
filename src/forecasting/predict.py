"""
Inference wrapper for trained attack forecasting models.
"""

from typing import Union, Optional, List
from pathlib import Path
import json
import joblib
import numpy as np
import pandas as pd


class ForecastingPredictor:
    """Production inference wrapper for 1-minute network attack forecasting."""

    def __init__(
        self,
        model_path: Union[str, Path],
        threshold: float = 0.5,
        metadata_path: Optional[Union[str, Path]] = None
    ):
        self.model_path = Path(model_path)
        self.threshold = float(threshold)
        self.model = None
        self.expected_features: List[str] = []
        self.metadata = {}

        self.load_model(self.model_path)

        if metadata_path is not None:
            self.load_metadata(Path(metadata_path))
        else:
            # Check default metadata location adjacent to model
            default_meta = self.model_path.parent / "forecasting_model_metadata.json"
            if default_meta.exists():
                self.load_metadata(default_meta)

    def load_model(self, model_path: Path):
        """Load fitted model artifact from disk."""
        if not model_path.exists():
            raise FileNotFoundError(f"Model artifact not found at {model_path}")
        self.model = joblib.load(model_path)

    def load_metadata(self, metadata_path: Path):
        """Load feature names, ordering, and optimal threshold from metadata."""
        if metadata_path.exists():
            with open(metadata_path, "r", encoding="utf-8") as f:
                self.metadata = json.load(f)
            self.expected_features = self.metadata.get("feature_names", [])
            if "selected_threshold" in self.metadata:
                self.threshold = float(self.metadata["selected_threshold"])

    def validate_features(self, X: Union[pd.DataFrame, np.ndarray]) -> pd.DataFrame:
        """Validate feature count, names, and order, returning DataFrame with feature names."""
        if isinstance(X, pd.DataFrame):
            if self.expected_features:
                missing = [f for f in self.expected_features if f not in X.columns]
                if missing:
                    raise ValueError(f"Input features missing required columns: {missing}")
                # Enforce strict column ordering
                return X[self.expected_features].astype(np.float64).copy()
            return X.astype(np.float64).copy()
        elif isinstance(X, np.ndarray):
            if self.expected_features and X.shape[1] != len(self.expected_features):
                raise ValueError(
                    f"Expected {len(self.expected_features)} features, got {X.shape[1]}"
                )
            cols = self.expected_features if self.expected_features else [f"f_{i}" for i in range(X.shape[1])]
            return pd.DataFrame(X, columns=cols, dtype=np.float64)
        else:
            raise TypeError(f"Unsupported input type: {type(X)}")

    def predict_proba(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """Output predicted attack probability for future window W_(t+1)."""
        X_df = self.validate_features(X)
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(X_df)
            # Return positive class (attack) probability
            if probs.ndim == 2 and probs.shape[1] >= 2:
                return probs[:, 1]
            return probs.ravel()
        elif hasattr(self.model, "decision_function"):
            decision = self.model.decision_function(X_df)
            # Sigmoid approximation
            return 1.0 / (1.0 + np.exp(-decision))
        else:
            # Fallback for models without probabilities (e.g. baseline dummy)
            return self.model.predict(X_df).astype(np.float64)

    def predict(
        self,
        X: Union[pd.DataFrame, np.ndarray],
        threshold: Optional[float] = None
    ) -> np.ndarray:
        """
        Predict binary attack outcome for future window W_(t+1).
        Applies decision threshold to predicted probabilities.
        """
        th = float(threshold) if threshold is not None else self.threshold
        probs = self.predict_proba(X)
        return (probs >= th).astype(int)
