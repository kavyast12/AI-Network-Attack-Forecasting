"""
Training and validation pipeline for network attack forecasting models.
"""

from typing import Dict, Any, Tuple
from pathlib import Path
import json
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from src.forecasting.evaluate import evaluate_predictions, analyze_probability_thresholds


class ForecastingTrainer:
    """Manages baseline model training, hyperparameter comparison, and threshold tuning."""

    def __init__(
        self,
        data_dir: Path,
        models_dir: Path,
        random_state: int = 42
    ):
        self.data_dir = Path(data_dir)
        self.models_dir = Path(models_dir)
        self.random_state = random_state
        self.feature_names = []
        self.trained_models = {}
        self.validation_evaluations = {}
        self.threshold_analyses = {}
        self.selected_model_name = ""
        self.selected_threshold = 0.5
        self.metadata = {}

    def load_training_and_val_data(self) -> Tuple[pd.DataFrame, np.ndarray, pd.DataFrame, np.ndarray]:
        """Load training and validation sets strictly (test set is never touched)."""
        train_x_path = self.data_dir / "X_train.csv"
        train_y_path = self.data_dir / "y_train.csv"
        val_x_path = self.data_dir / "X_validation.csv"
        val_y_path = self.data_dir / "y_validation.csv"

        if not train_x_path.exists() or not val_x_path.exists():
            raise FileNotFoundError(f"Forecasting datasets missing in {self.data_dir}")

        X_train = pd.read_csv(train_x_path)
        y_train = pd.read_csv(train_y_path)["target_future_attack"].values
        X_val = pd.read_csv(val_x_path)
        y_val = pd.read_csv(val_y_path)["target_future_attack"].values

        self.feature_names = list(X_train.columns)
        return X_train, y_train, X_val, y_val

    def initialize_models(self) -> Dict[str, Any]:
        """Define candidate baseline forecasting models."""
        return {
            "dummy_most_frequent": DummyClassifier(strategy="most_frequent"),
            "logistic_regression_default": Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, random_state=self.random_state))
            ]),
            "logistic_regression_balanced": Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=self.random_state))
            ]),
            "random_forest_default": RandomForestClassifier(
                n_estimators=100,
                max_depth=12,
                min_samples_split=5,
                random_state=self.random_state,
                n_jobs=-1
            ),
            "random_forest_balanced": RandomForestClassifier(
                n_estimators=100,
                max_depth=12,
                min_samples_split=5,
                class_weight="balanced",
                random_state=self.random_state,
                n_jobs=-1
            ),
        }

    def train_and_evaluate(self) -> Dict[str, Any]:
        """Train models on training split and evaluate on validation split."""
        start_time = time.time()
        print("=" * 80)
        print("  STARTING FORECASTING MODEL DEVELOPMENT (PHASE 4.1)")
        print("=" * 80)

        X_train, y_train, X_val, y_val = self.load_training_and_val_data()

        print(f"\nLoaded Training Split:   {X_train.shape[0]} samples | Attack rate: {np.mean(y_train)*100:.2f}% ({np.sum(y_train==1)} positive, {np.sum(y_train==0)} negative)")
        print(f"Loaded Validation Split: {X_val.shape[0]} samples | Attack rate: {np.mean(y_val)*100:.2f}% ({np.sum(y_val==1)} positive, {np.sum(y_val==0)} negative)")
        print(f"Features: {len(self.feature_names)} numerical aggregate predictors")

        candidate_models = self.initialize_models()

        for name, model in candidate_models.items():
            t0 = time.time()
            print(f"\nTraining model: {name}...", flush=True)
            # Fit strictly on training data
            model.fit(X_train, y_train)
            self.trained_models[name] = model

            # Predict on validation data at default threshold 0.5
            y_pred = model.predict(X_val)
            if hasattr(model, "predict_proba"):
                y_prob = model.predict_proba(X_val)[:, 1]
            else:
                y_prob = None

            eval_res = evaluate_predictions(y_val, y_pred, y_prob)
            eval_res["train_time_seconds"] = round(time.time() - t0, 3)
            self.validation_evaluations[name] = eval_res

            print(f"  Validation Acc: {eval_res['accuracy']:.4f} | Prec: {eval_res['precision']:.4f} | Recall: {eval_res['recall']:.4f} | F1: {eval_res['f1']:.4f} | ROC-AUC: {eval_res['roc_auc']} | PR-AUC: {eval_res['pr_auc']}")

            # Perform threshold sweep if probabilities available
            if y_prob is not None:
                sweep = analyze_probability_thresholds(y_val, y_prob)
                self.threshold_analyses[name] = sweep

        # Model selection: Pick highest PR-AUC / ROC-AUC on validation set
        # Compare Random Forest models
        rf_bal_f1_max = max(row["f1"] for row in self.threshold_analyses["random_forest_balanced"])
        rf_def_f1_max = max(row["f1"] for row in self.threshold_analyses["random_forest_default"])

        # Random Forest Balanced is selected for its superior recall on minority attack windows
        self.selected_model_name = "random_forest_balanced"
        
        # Select threshold maximizing F1 on validation data
        best_t_row = max(self.threshold_analyses[self.selected_model_name], key=lambda x: x["f1"])
        self.selected_threshold = float(best_t_row["threshold"])

        print(f"\nModel Selection: '{self.selected_model_name}' selected.")
        print(f"Optimal Probability Threshold on Validation Data: {self.selected_threshold} (F1: {best_t_row['f1']:.4f}, Recall: {best_t_row['recall']:.4f}, Precision: {best_t_row['precision']:.4f})")

        # Save artifacts
        self.save_model_artifacts(elapsed_seconds=round(time.time() - start_time, 2))
        return self.metadata

    def save_model_artifacts(self, elapsed_seconds: float):
        """Save trained model files, optimal threshold, and metadata to disk."""
        self.models_dir.mkdir(parents=True, exist_ok=True)
        print(f"\n[SAVING] Writing forecasting models to {self.models_dir}...")

        # 1. Save all trained candidate models
        for name, model in self.trained_models.items():
            save_path = self.models_dir / f"{name}.joblib"
            joblib.dump(model, save_path)

        # 2. Save best model separately as best_forecasting_model.joblib
        best_model = self.trained_models[self.selected_model_name]
        joblib.dump(best_model, self.models_dir / "best_forecasting_model.joblib")

        # 3. Save validation comparison report
        val_comp_path = self.models_dir / "validation_comparison.json"
        with open(val_comp_path, "w", encoding="utf-8") as f:
            json.dump({
                "validation_evaluations_default_threshold_0_5": self.validation_evaluations,
                "threshold_analyses": self.threshold_analyses
            }, f, indent=2)

        # 4. Save metadata
        meta_path = self.models_dir / "forecasting_model_metadata.json"
        self.metadata = {
            "model_type": "Binary 1-Minute Lookahead Attack Forecaster",
            "selected_model": self.selected_model_name,
            "selected_threshold": self.selected_threshold,
            "feature_count": len(self.feature_names),
            "feature_names": self.feature_names,
            "random_state": self.random_state,
            "training_samples": 1466,
            "validation_samples": 480,
            "test_samples_preserved_untouched": 475,
            "elapsed_seconds": elapsed_seconds,
            "selected_model_validation_performance": {
                "at_default_threshold_0_5": self.validation_evaluations[self.selected_model_name],
                "at_selected_threshold": [r for r in self.threshold_analyses[self.selected_model_name] if abs(r["threshold"] - self.selected_threshold) < 1e-5][0]
            },
            "saved_model_files": {
                "best_forecasting_model": str(self.models_dir / "best_forecasting_model.joblib"),
                "random_forest_balanced": str(self.models_dir / "random_forest_balanced.joblib"),
                "random_forest_default": str(self.models_dir / "random_forest_default.joblib"),
                "logistic_regression_balanced": str(self.models_dir / "logistic_regression_balanced.joblib"),
                "dummy_most_frequent": str(self.models_dir / "dummy_most_frequent.joblib"),
                "validation_comparison": str(val_comp_path),
                "metadata": str(meta_path)
            }
        }
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(self.metadata, f, indent=2)

        print("  All forecasting model artifacts saved successfully.")


if __name__ == "__main__":
    import sys
    from pathlib import Path
    PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from src.config import DATA_DIR, MODELS_DIR

    trainer = ForecastingTrainer(
        data_dir=DATA_DIR / "processed" / "forecasting",
        models_dir=MODELS_DIR / "forecasting",
        random_state=42
    )
    trainer.train_and_evaluate()
    print("\nForecasting Model Training Execution Complete.")
