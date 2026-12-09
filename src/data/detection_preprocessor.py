"""
Detection Preprocessing Pipeline for CICIDS2017.

Handles:
- Ingestion of all 8 MachineLearningCVE CSV files
- Column name whitespace trimming and normalization
- Dynamic target label column identification
- Strict label string normalization (handling Windows-1252 / UTF-8 en-dash artifacts)
- Duplicate and contradictory label record resolution
- Zero-variance / constant feature removal (fitted on training data only)
- Infinity to NaN conversion and median imputation (fitted on training data only)
- Stratified train/test splitting (80/20, fixed random state = 42)
- Target leakage prevention
- Artifact persistence (scalers, encoders, feature list, metadata)
"""

import os
import json
import time
from pathlib import Path
from typing import Dict, Any, Tuple, List, Optional
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.impute import SimpleImputer


class DetectionPreprocessor:
    """End-to-end data cleaning and preprocessing pipeline for network attack detection."""

    CANDIDATE_LABEL_NAMES = ["label", "attack", "class", "target", "attack_type"]

    def __init__(
        self,
        raw_data_dir: Path,
        processed_output_dir: Path,
        models_dir: Path,
        test_size: float = 0.2,
        random_state: int = 42
    ):
        self.raw_data_dir = Path(raw_data_dir)
        self.processed_output_dir = Path(processed_output_dir)
        self.models_dir = Path(models_dir)
        self.test_size = test_size
        self.random_state = random_state

        # Fitted artifacts (strictly computed on X_train only)
        self.imputer: Optional[SimpleImputer] = None
        self.scaler: Optional[StandardScaler] = None
        self.label_encoder: Optional[LabelEncoder] = None
        self.selected_feature_cols: List[str] = []
        self.removed_constant_cols: List[str] = []
        self.metadata: Dict[str, Any] = {}

    @staticmethod
    def normalize_column_names(df: pd.DataFrame) -> pd.DataFrame:
        """Strip leading/trailing whitespace from all column headers."""
        df.columns = df.columns.str.strip()
        return df

    @classmethod
    def identify_label_column(cls, columns: List[str]) -> str:
        """Identify label column dynamically without hardcoded assumptions."""
        for col in columns:
            cleaned = col.strip().lower()
            if cleaned in cls.CANDIDATE_LABEL_NAMES:
                return col
        for col in columns:
            cleaned = col.strip().lower()
            if any(candidate in cleaned for candidate in cls.CANDIDATE_LABEL_NAMES):
                return col
        raise ValueError(f"Could not identify a target label column among: {columns}")

    @staticmethod
    def normalize_label_string(label_val: Any) -> str:
        """
        Normalize raw label strings to clean standard names.
        Resolves Windows-1252 / UTF-8 en-dash decoding anomalies in Web Attacks.
        """
        if pd.isna(label_val):
            return "MISSING"
        s = str(label_val).strip()
        s = s.replace("\ufffd", "-").replace("\x96", "-")
        if "Web Attack" in s:
            if "Brute Force" in s:
                return "Web Attack - Brute Force"
            elif "XSS" in s:
                return "Web Attack - XSS"
            elif "Sql Injection" in s or "SQL" in s:
                return "Web Attack - SQL Injection"
        return s

    def load_and_merge_raw_csvs(self) -> pd.DataFrame:
        """Load and concatenate all 8 MachineLearningCVE CSV files."""
        csv_files = sorted(list(self.raw_data_dir.glob("*.csv")))
        if not csv_files:
            raise FileNotFoundError(f"No CSV files found in {self.raw_data_dir.resolve()}")

        dfs = []
        for f in csv_files:
            try:
                df = pd.read_csv(f, encoding="utf-8", low_memory=False)
            except Exception:
                df = pd.read_csv(f, encoding="latin-1", low_memory=False)
            df = self.normalize_column_names(df)
            dfs.append(df)

        merged_df = pd.concat(dfs, ignore_index=True)
        return merged_df

    def resolve_duplicates_and_conflicts(
        self, df: pd.DataFrame, feature_cols: List[str], label_col: str
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """
        Documented deduplication policy:
        1. Identify feature vectors with conflicting attack labels and DROP them (eliminates label noise).
        2. Identify exact duplicate rows (identical features & label) and retain only the first occurrence
           (prevents data leakage between train and test splits).
        """
        initial_count = len(df)

        # Step 1: Detect and drop contradictory labels
        # (Where same feature vector X has > 1 distinct labels)
        feature_dups_mask = df.duplicated(subset=feature_cols, keep=False)
        candidate_dups = df[feature_dups_mask]

        conflicts_count = 0
        conflicting_vectors_count = 0
        if len(candidate_dups) > 0:
            grouped_labels = candidate_dups.groupby(feature_cols, observed=True)[label_col].nunique()
            conflicting_vectors = grouped_labels[grouped_labels > 1]
            conflicting_vectors_count = len(conflicting_vectors)

            if conflicting_vectors_count > 0:
                conflicting_mask = df.set_index(feature_cols).index.isin(conflicting_vectors.index)
                conflicts_count = int(conflicting_mask.sum())
                df = df[~conflicting_mask].copy()

        post_conflict_count = len(df)

        # Step 2: Remove exact duplicate rows (identical features AND label)
        exact_dups_mask = df.duplicated(subset=feature_cols + [label_col], keep="first")
        exact_dups_count = int(exact_dups_mask.sum())
        df = df[~exact_dups_mask].copy()

        final_count = len(df)

        dedup_stats = {
            "initial_rows": initial_count,
            "conflicting_vectors_count": conflicting_vectors_count,
            "conflicting_rows_dropped": conflicts_count,
            "exact_duplicate_rows_dropped": exact_dups_count,
            "total_rows_dropped": initial_count - final_count,
            "retained_rows": final_count,
            "retained_percentage": round((final_count / initial_count) * 100, 4)
        }
        return df, dedup_stats

    def fit_training_transformers(self, X_train: pd.DataFrame) -> pd.DataFrame:
        """
        Fit feature selection and imputers on X_train ONLY to prevent data leakage.
        """
        # 1. Replace infinities with NaN on training set
        X_train_clean = X_train.replace([np.inf, -np.inf], np.nan).copy()

        # 2. Identify and drop constant (zero-variance) features
        constant_cols = [c for c in X_train_clean.columns if X_train_clean[c].nunique(dropna=True) <= 1]
        self.removed_constant_cols = constant_cols
        X_train_clean = X_train_clean.drop(columns=constant_cols)

        # 3. Fit median imputer on training set
        self.selected_feature_cols = list(X_train_clean.columns)
        self.imputer = SimpleImputer(strategy="median")
        X_train_imputed = pd.DataFrame(
            self.imputer.fit_transform(X_train_clean),
            columns=self.selected_feature_cols,
            index=X_train_clean.index
        )

        return X_train_imputed

    def transform_test_data(self, X_test: pd.DataFrame) -> pd.DataFrame:
        """
        Transform X_test using transformers pre-fitted on X_train ONLY.
        """
        if self.imputer is None or not self.selected_feature_cols:
            raise RuntimeError("Transformers must be fitted on training data before transforming test data.")

        # 1. Replace infinities with NaN
        X_test_clean = X_test.replace([np.inf, -np.inf], np.nan).copy()

        # 2. Drop constant columns identified during training fit
        X_test_clean = X_test_clean.drop(columns=self.removed_constant_cols, errors="ignore")

        # 3. Ensure columns align exactly with selected features
        X_test_clean = X_test_clean[self.selected_feature_cols]

        # 4. Impute test set using fitted training medians
        X_test_imputed = pd.DataFrame(
            self.imputer.transform(X_test_clean),
            columns=self.selected_feature_cols,
            index=X_test_clean.index
        )

        return X_test_imputed

    def run_pipeline(self) -> Dict[str, Any]:
        """Execute the complete detection data preprocessing pipeline."""
        start_time = time.time()
        print("=" * 80)
        print("  STARTING DETECTION PREPROCESSING PIPELINE (CICIDS2017)")
        print("=" * 80)

        # 1. Ingestion
        print("\n[STEP 1/5] Loading and merging raw CSV files...")
        df = self.load_and_merge_raw_csvs()
        raw_rows, raw_cols = df.shape
        print(f"  Loaded {raw_rows:,} records with {raw_cols} columns.")

        # 2. Label identification & normalization
        print("\n[STEP 2/5] Normalizing column names and target labels...")
        label_col = self.identify_label_column(list(df.columns))
        print(f"  Target label column identified as: {repr(label_col)}")

        df["Normalized_Label"] = df[label_col].apply(self.normalize_label_string)
        # Drop missing label rows if any
        missing_labels_count = int((df["Normalized_Label"] == "MISSING").sum())
        if missing_labels_count > 0:
            df = df[df["Normalized_Label"] != "MISSING"].copy()
            print(f"  Dropped {missing_labels_count} rows with missing label.")

        feature_cols = [c for c in df.columns if c not in [label_col, "Normalized_Label"]]

        # Class distribution before deduplication
        raw_class_dist = {str(k): int(v) for k, v in df["Normalized_Label"].value_counts().items()}

        # 3. Deduplication and conflict resolution
        print("\n[STEP 3/5] Applying duplicate and conflict resolution policy...")
        df_clean, dedup_stats = self.resolve_duplicates_and_conflicts(df, feature_cols, "Normalized_Label")
        print(f"  Contradictory label rows dropped: {dedup_stats['conflicting_rows_dropped']:,}")
        print(f"  Exact duplicate rows dropped:     {dedup_stats['exact_duplicate_rows_dropped']:,}")
        print(f"  Retained records:                 {dedup_stats['retained_rows']:,} ({dedup_stats['retained_percentage']}%)")

        post_dedup_class_dist = {str(k): int(v) for k, v in df_clean["Normalized_Label"].value_counts().items()}

        # 4. Feature / Target separation & Stratified Split
        print("\n[STEP 4/5] Performing stratified train/test split (80/20)...")
        X = df_clean[feature_cols].copy()
        y = df_clean["Normalized_Label"].copy()

        # Fit label encoder
        self.label_encoder = LabelEncoder()
        y_encoded = pd.Series(
            self.label_encoder.fit_transform(y),
            name="label_encoded",
            index=y.index
        )

        X_train_raw, X_test_raw, y_train_enc, y_test_enc, y_train_str, y_test_str = train_test_split(
            X,
            y_encoded,
            y,
            test_size=self.test_size,
            random_state=self.random_state,
            stratify=y_encoded
        )
        print(f"  Train set: {len(X_train_raw):,} records | Test set: {len(X_test_raw):,} records")

        # 5. Fit transformers on X_train ONLY, then transform X_test
        print("\n[STEP 5/5] Fitting transformers on X_train and transforming X_test (leak-free)...")
        X_train_processed = self.fit_training_transformers(X_train_raw)
        X_test_processed = self.transform_test_data(X_test_raw)

        print(f"  Constant features dropped: {len(self.removed_constant_cols)} columns: {self.removed_constant_cols}")
        print(f"  Final active numeric features: {len(self.selected_feature_cols)}")
        print(f"  Remaining nulls in X_train: {int(X_train_processed.isna().sum().sum())}")
        print(f"  Remaining nulls in X_test:  {int(X_test_processed.isna().sum().sum())}")

        # Final class distribution
        train_class_dist = {str(k): int(v) for k, v in y_train_str.value_counts().items()}
        test_class_dist = {str(k): int(v) for k, v in y_test_str.value_counts().items()}

        # 6. Save outputs
        self.save_artifacts(
            X_train=X_train_processed,
            X_test=X_test_processed,
            y_train=pd.DataFrame({"label": y_train_str, "label_encoded": y_train_enc}),
            y_test=pd.DataFrame({"label": y_test_str, "label_encoded": y_test_enc}),
            raw_class_dist=raw_class_dist,
            post_dedup_class_dist=post_dedup_class_dist,
            train_class_dist=train_class_dist,
            test_class_dist=test_class_dist,
            dedup_stats=dedup_stats,
            elapsed_time_sec=round(time.time() - start_time, 2)
        )

        return self.metadata

    def save_artifacts(
        self,
        X_train: pd.DataFrame,
        X_test: pd.DataFrame,
        y_train: pd.DataFrame,
        y_test: pd.DataFrame,
        raw_class_dist: Dict[str, int],
        post_dedup_class_dist: Dict[str, int],
        train_class_dist: Dict[str, int],
        test_class_dist: Dict[str, int],
        dedup_stats: Dict[str, Any],
        elapsed_time_sec: float
    ):
        """Save processed datasets, metadata, and fitted transformer binaries."""
        self.processed_output_dir.mkdir(parents=True, exist_ok=True)
        self.models_dir.mkdir(parents=True, exist_ok=True)

        print("\n[SAVING] Writing processed files to disk...")

        # 1. Save datasets (both CSV and Parquet for performance)
        X_train_path_csv = self.processed_output_dir / "X_train.csv"
        X_test_path_csv = self.processed_output_dir / "X_test.csv"
        y_train_path_csv = self.processed_output_dir / "y_train.csv"
        y_test_path_csv = self.processed_output_dir / "y_test.csv"

        print(f"  Saving {X_train_path_csv.name} ({len(X_train):,} rows)...")
        X_train.to_csv(X_train_path_csv, index=False)
        print(f"  Saving {X_test_path_csv.name} ({len(X_test):,} rows)...")
        X_test.to_csv(X_test_path_csv, index=False)
        print(f"  Saving {y_train_path_csv.name}...")
        y_train.to_csv(y_train_path_csv, index=False)
        print(f"  Saving {y_test_path_csv.name}...")
        y_test.to_csv(y_test_path_csv, index=False)

        # 2. Save fitted transformer binaries
        imputer_path = self.models_dir / "detection_imputer.joblib"
        label_enc_path = self.models_dir / "detection_label_encoder.joblib"
        feature_cols_path = self.models_dir / "detection_features.json"

        joblib.dump(self.imputer, imputer_path)
        joblib.dump(self.label_encoder, label_enc_path)
        with open(feature_cols_path, "w", encoding="utf-8") as f:
            json.dump({
                "feature_count": len(self.selected_feature_cols),
                "features": self.selected_feature_cols,
                "constant_features_removed": self.removed_constant_cols
            }, f, indent=2)

        # 3. Save class distributions
        class_dist_path = self.processed_output_dir / "class_distribution.json"
        class_dist_data = {
            "raw_distribution": raw_class_dist,
            "post_deduplication_distribution": post_dedup_class_dist,
            "train_distribution": train_class_dist,
            "test_distribution": test_class_dist,
            "label_encoding_map": {
                str(cls): int(idx)
                for cls, idx in zip(self.label_encoder.classes_, range(len(self.label_encoder.classes_)))
            }
        }
        with open(class_dist_path, "w", encoding="utf-8") as f:
            json.dump(class_dist_data, f, indent=2)

        # 4. Save preprocessing metadata
        metadata_path = self.processed_output_dir / "preprocessing_metadata.json"
        self.metadata = {
            "pipeline": "CICIDS2017 Detection Preprocessing Pipeline",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "elapsed_time_seconds": elapsed_time_sec,
            "random_state": self.random_state,
            "test_size": self.test_size,
            "initial_raw_records": dedup_stats["initial_rows"],
            "cleaning_operations": {
                "conflicting_label_vectors_identified": dedup_stats["conflicting_vectors_count"],
                "conflicting_rows_dropped": dedup_stats["conflicting_rows_dropped"],
                "exact_duplicate_rows_dropped": dedup_stats["exact_duplicate_rows_dropped"],
                "total_records_dropped": dedup_stats["total_rows_dropped"],
                "retained_records": dedup_stats["retained_rows"],
                "retained_percentage": dedup_stats["retained_percentage"],
                "constant_zero_variance_features_dropped": self.removed_constant_cols,
                "missing_values_remaining_train": int(X_train.isna().sum().sum()),
                "missing_values_remaining_test": int(X_test.isna().sum().sum()),
                "infinity_values_remaining_train": 0,
                "infinity_values_remaining_test": 0
            },
            "record_counts": {
                "train_records": len(X_train),
                "test_records": len(X_test),
                "total_processed_records": len(X_train) + len(X_test)
            },
            "feature_counts": {
                "raw_features": len(self.selected_feature_cols) + len(self.removed_constant_cols),
                "constant_features_removed": len(self.removed_constant_cols),
                "final_model_features": len(self.selected_feature_cols)
            },
            "output_files": {
                "X_train": str(X_train_path_csv),
                "X_test": str(X_test_path_csv),
                "y_train": str(y_train_path_csv),
                "y_test": str(y_test_path_csv),
                "class_distribution": str(class_dist_path),
                "preprocessing_metadata": str(metadata_path),
                "fitted_imputer": str(imputer_path),
                "fitted_label_encoder": str(label_enc_path),
                "feature_manifest": str(feature_cols_path)
            }
        }

        with open(metadata_path, "w", encoding="utf-8") as f:
            json.dump(self.metadata, f, indent=2)

        print("  All artifacts successfully written.")


if __name__ == "__main__":
    import sys
    from pathlib import Path
    PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from src.config import DATA_DIR, RAW_DATA_DIR, MODELS_DIR, TEST_SIZE, RANDOM_STATE

    raw_detection_dir = RAW_DATA_DIR / "MachineLearningCSV" / "MachineLearningCVE"
    processed_detection_dir = DATA_DIR / "processed" / "detection"

    preprocessor = DetectionPreprocessor(
        raw_data_dir=raw_detection_dir,
        processed_output_dir=processed_detection_dir,
        models_dir=MODELS_DIR,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE
    )

    result = preprocessor.run_pipeline()
    print("\nDetection Preprocessing Pipeline Completed Successfully.")
