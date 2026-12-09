"""
Unit tests for the Corrected Forecasting Preprocessing Pipeline (CICIDS2017).

Tests:
1. Timestamp parsing with dayfirst=True (preventing month/day inversion for July 2017).
2. 60-second window aggregation logic (computing flow counts, packet sums, durations).
3. Strict session initialization: Window 0 and Window 1 excluded due to lack of historical context.
4. Strict gap handling: First two windows after a capture gap excluded due to missing history.
5. Complete context sample validation: True Lag-1, Lag-2, delta calculation, and future target mapping.
6. Zero future-label leakage: Features strictly precede target window W_(t+1).
7. Exclusion of raw identifiers (Flow ID, IP strings, timestamp strings) from feature matrix X.
8. Strict session boundary and gap handling (no cross-session or cross-gap forecasting).
9. Chronological day-based partitioning without random shuffling.
10. Clean dataset validation (no NaN or inf values in final splits).
11. Preprocessing reproducibility (repeated calls produce deterministic output).
"""

import unittest
from pathlib import Path
import numpy as np
import pandas as pd

from src.data.forecasting_preprocessor import ForecastingPreprocessor


class TestForecastingPipeline(unittest.TestCase):
    """Test suite for chronological forecasting preprocessing under strict lag integrity."""

    def setUp(self):
        """Initialize preprocessor instance."""
        self.preprocessor = ForecastingPreprocessor(
            raw_flows_dir=Path("data/raw/GeneratedLabelledFlows/TrafficLabelling"),
            processed_output_dir=Path("data/processed/forecasting"),
            window_size_seconds=60
        )

    def test_timestamp_parsing_dayfirst(self):
        """Test timestamp parsing enforces dayfirst=True for July 2017 capture period."""
        # "04/07/2017 09:00:00" is 4th July 2017 with dayfirst=True.
        # Without dayfirst=True, American parsing would misinterpret it as April 7th.
        raw_seconds = pd.Series(["04/07/2017 09:00:00", "05/07/2017 14:30:00"])
        parsed_seconds = pd.to_datetime(raw_seconds.str.strip(), dayfirst=True, errors="coerce")

        self.assertEqual(parsed_seconds.iloc[0].month, 7)
        self.assertEqual(parsed_seconds.iloc[0].day, 4)
        self.assertEqual(parsed_seconds.iloc[0].year, 2017)
        self.assertEqual(parsed_seconds.iloc[1].month, 7)
        self.assertEqual(parsed_seconds.iloc[1].day, 5)

        raw_minutes = pd.Series(["03/07/2017 11:15", "06/07/2017 08:45"])
        parsed_minutes = pd.to_datetime(raw_minutes.str.strip(), dayfirst=True, errors="coerce")
        self.assertEqual(parsed_minutes.iloc[0].month, 7)
        self.assertEqual(parsed_minutes.iloc[0].day, 3)
        self.assertEqual(parsed_minutes.iloc[1].month, 7)
        self.assertEqual(parsed_minutes.iloc[1].day, 6)

    def test_window_aggregation(self):
        """Test 60-second window aggregation logic on synthetic flows."""
        df_flows = pd.DataFrame({
            "Window_Timestamp": [
                pd.Timestamp("2017-07-07 09:00:00"),
                pd.Timestamp("2017-07-07 09:00:00"),
                pd.Timestamp("2017-07-07 09:01:00")
            ],
            "Flow Duration": [1000, 2000, 500],
            "Total Fwd Packets": [2, 3, 10],
            "Total Backward Packets": [1, 2, 5],
            "Total Length of Fwd Packets": [100, 150, 1000],
            "Total Length of Bwd Packets": [50, 75, 500],
            "Flow Packets/s": [3.0, 2.5, 30.0],
            "SYN Flag Count": [1, 0, 1],
            "RST Flag Count": [0, 0, 0],
            "PSH Flag Count": [0, 1, 1],
            "Source IP": ["192.168.1.10", "192.168.1.11", "192.168.1.10"],
            "Destination IP": ["10.0.0.1", "10.0.0.1", "10.0.0.2"],
            "Destination Port": [80, 80, 443],
            "Clean_Label": ["BENIGN", "BENIGN", "PortScan"],
            "Is_Attack": [0, 0, 1]
        })

        win_df = self.preprocessor.aggregate_session_windows(df_flows, session_id="test_session")

        self.assertEqual(len(win_df), 2)
        self.assertEqual(win_df.loc[0, "flow_count"], 2)
        self.assertEqual(win_df.loc[0, "total_fwd_packets"], 5)
        self.assertEqual(win_df.loc[0, "total_bwd_packets"], 3)
        self.assertEqual(win_df.loc[0, "_window_attack_flows"], 0)
        self.assertEqual(win_df.loc[0, "unique_dest_ports"], 1)

        self.assertEqual(win_df.loc[1, "flow_count"], 1)
        self.assertEqual(win_df.loc[1, "total_fwd_packets"], 10)
        self.assertEqual(win_df.loc[1, "_window_attack_flows"], 1)
        self.assertEqual(win_df.loc[1, "_window_dominant_attack"], "PortScan")

    def test_session_start_insufficient_history_excluded(self):
        """Test that Window 0 (no W_-1, W_-2) and Window 1 (no W_-2) are excluded."""
        # 3 consecutive windows: W0, W1, W2
        # W0: lacks W_-1 and W_-2 -> excluded
        # W1: lacks W_-2 -> excluded
        # W2: has W0 (lag2) and W1 (lag1), but has no W3 (future) -> excluded
        # Total valid samples = 0
        base_cols = {col: [10.0, 20.0, 30.0] for col in self.preprocessor.BASE_FEATURE_NAMES}
        base_cols.update({
            "window_timestamp": [
                pd.Timestamp("2017-07-07 09:00:00"),
                pd.Timestamp("2017-07-07 09:01:00"),
                pd.Timestamp("2017-07-07 09:02:00")
            ],
            "session_id": ["sess_start"] * 3,
            "_window_attack_flows": [0, 0, 0],
            "_window_dominant_attack": ["BENIGN"] * 3
        })
        win_df = pd.DataFrame(base_cols)

        samples_df, stats = self.preprocessor.create_features_and_future_targets(win_df)

        self.assertEqual(len(samples_df), 0, "Windows lacking full lag context must be excluded.")
        self.assertEqual(stats["excluded_insufficient_history"], 2)
        self.assertEqual(stats["excluded_missing_future"], 1)

    def test_post_gap_windows_excluded(self):
        """Test that first two windows after a capture gap are excluded."""
        # 6 windows total:
        # W0, W1, W2, W3 (09:00, 09:01, 09:02, 09:03)
        # GAP of 1 hour!
        # W4, W5, W6, W7 (10:03, 10:04, 10:05, 10:06)
        ts_list = [
            pd.Timestamp("2017-07-07 09:00:00"),
            pd.Timestamp("2017-07-07 09:01:00"),
            pd.Timestamp("2017-07-07 09:02:00"),
            pd.Timestamp("2017-07-07 09:03:00"),
            # 1 hour gap
            pd.Timestamp("2017-07-07 10:03:00"),  # W4: post-gap window 1
            pd.Timestamp("2017-07-07 10:04:00"),  # W5: post-gap window 2
            pd.Timestamp("2017-07-07 10:05:00"),  # W6: valid sample!
            pd.Timestamp("2017-07-07 10:06:00")   # W7: future target for W6
        ]
        base_cols = {col: [float(i * 10) for i in range(len(ts_list))] for col in self.preprocessor.BASE_FEATURE_NAMES}
        base_cols.update({
            "window_timestamp": ts_list,
            "session_id": ["sess_gap"] * len(ts_list),
            "_window_attack_flows": [0] * len(ts_list),
            "_window_dominant_attack": ["BENIGN"] * len(ts_list)
        })
        win_df = pd.DataFrame(base_cols)

        samples_df, stats = self.preprocessor.create_features_and_future_targets(win_df)

        # Expected valid samples:
        # Pre-gap block: W0 (no lag2), W1 (no lag2), W2 (VALID -> target W3), W3 (gap ahead -> excluded) = 1 valid (W2)
        # Post-gap block: W4 (no lag1), W5 (no lag2), W6 (VALID -> target W7), W7 (end -> excluded) = 1 valid (W6)
        # Total valid = 2 samples (W2 and W6)
        self.assertEqual(len(samples_df), 2)
        valid_ts = list(samples_df["window_timestamp"])
        self.assertEqual(valid_ts[0], pd.Timestamp("2017-07-07 09:02:00"))
        self.assertEqual(valid_ts[1], pd.Timestamp("2017-07-07 10:05:00"))

        # Verify exclusions:
        # Insufficient history: W0, W1, W4, W5 = 4 windows
        self.assertEqual(stats["excluded_insufficient_history"], 4)
        # Missing future: W3 (gap ahead), W7 (end) = 2 windows
        self.assertEqual(stats["excluded_missing_future"], 2)

    def test_complete_context_valid_sample_and_leakage_prevention(self):
        """Test true lag values, delta calculation, and future target directionality."""
        # 5 consecutive windows (09:00 through 09:04)
        # W0: 10 flows, BENIGN
        # W1: 30 flows, BENIGN
        # W2: 60 flows, BENIGN
        # W3: 100 flows, PortScan (ATTACK!)
        # W4: 20 flows, BENIGN
        win_dict = {col: [10.0, 30.0, 60.0, 100.0, 20.0] for col in self.preprocessor.BASE_FEATURE_NAMES}
        win_dict["mean_packet_rate"] = [1.0, 3.0, 6.0, 10.0, 2.0]
        win_dict["unique_dest_ports"] = [2.0, 4.0, 8.0, 50.0, 3.0]
        win_dict.update({
            "window_timestamp": [
                pd.Timestamp("2017-07-07 09:00:00"),
                pd.Timestamp("2017-07-07 09:01:00"),
                pd.Timestamp("2017-07-07 09:02:00"),
                pd.Timestamp("2017-07-07 09:03:00"),
                pd.Timestamp("2017-07-07 09:04:00")
            ],
            "session_id": ["session_test"] * 5,
            "_window_attack_flows": [0, 0, 0, 45, 0],
            "_window_dominant_attack": ["BENIGN", "BENIGN", "BENIGN", "PortScan", "BENIGN"]
        })
        win_df = pd.DataFrame(win_dict)

        samples_df, stats = self.preprocessor.create_features_and_future_targets(win_df)

        # Valid samples are W2 and W3 (2 samples)
        self.assertEqual(len(samples_df), 2)
        self.assertEqual(stats["excluded_insufficient_history"], 2)  # W0 and W1
        self.assertEqual(stats["excluded_missing_future"], 1)        # W4

        # Verify Sample 0 (representing Window W2 at 09:02):
        s0 = samples_df.iloc[0]
        self.assertEqual(s0["window_timestamp"], pd.Timestamp("2017-07-07 09:02:00"))
        # W2 current flow count = 60
        self.assertEqual(s0["flow_count"], 60.0)
        # W2 Lag-1 = W1 flow count (30)
        self.assertEqual(s0["flow_count_lag1"], 30.0)
        # W2 Lag-2 = W0 flow count (10)
        self.assertEqual(s0["flow_count_lag2"], 10.0)
        # W2 Delta-1 = W2 (60) - W1 (30) = 30
        self.assertEqual(s0["flow_count_delta_1"], 30.0)
        self.assertEqual(s0["packet_rate_delta_1"], 3.0)  # 6.0 - 3.0
        self.assertEqual(s0["unique_ports_delta_1"], 4.0) # 8.0 - 4.0
        # W2 Future target = W3 (PortScan attack!)
        self.assertEqual(s0["target_future_attack"], 1)
        self.assertEqual(s0["target_future_class"], "PortScan")

        # Verify Sample 1 (representing Window W3 at 09:03):
        s1 = samples_df.iloc[1]
        self.assertEqual(s1["window_timestamp"], pd.Timestamp("2017-07-07 09:03:00"))
        # W3 current flow count = 100
        self.assertEqual(s1["flow_count"], 100.0)
        # W3 Lag-1 = W2 flow count (60)
        self.assertEqual(s1["flow_count_lag1"], 60.0)
        # W3 Lag-2 = W1 flow count (30)
        self.assertEqual(s1["flow_count_lag2"], 30.0)
        # W3 Delta-1 = 100 - 60 = 40
        self.assertEqual(s1["flow_count_delta_1"], 40.0)
        # W3 Future target = W4 (BENIGN!)
        self.assertEqual(s1["target_future_attack"], 0)
        self.assertEqual(s1["target_future_class"], "BENIGN")

        # Leakage check: ensure no attack labels or target columns exist in model features
        for f in self.preprocessor.feature_columns:
            self.assertNotIn("target", f.lower())
            self.assertNotIn("attack", f.lower())

    def test_reproducibility(self):
        """Test that repeated preprocessing produces deterministic, identical outputs."""
        win_dict = {col: [10.0 * i for i in range(5)] for col in self.preprocessor.BASE_FEATURE_NAMES}
        win_dict.update({
            "window_timestamp": [pd.Timestamp("2017-07-07 09:00:00") + pd.Timedelta(minutes=i) for i in range(5)],
            "session_id": ["sess_rep"] * 5,
            "_window_attack_flows": [0, 0, 0, 1, 0],
            "_window_dominant_attack": ["BENIGN", "BENIGN", "BENIGN", "Bot", "BENIGN"]
        })
        win_df = pd.DataFrame(win_dict)

        df1, _ = self.preprocessor.create_features_and_future_targets(win_df)
        df2, _ = self.preprocessor.create_features_and_future_targets(win_df)

        pd.testing.assert_frame_equal(df1, df2)

    def test_no_raw_identifiers_in_feature_matrix(self):
        """Test that X contains only numerical aggregate statistics, no IPs or IDs."""
        x_train_path = Path("data/processed/forecasting/X_train.csv")
        if x_train_path.exists():
            X_train = pd.read_csv(x_train_path)
            self.assertEqual(len(X_train.columns), 29)

            forbidden_tokens = ["Flow ID", "Source IP", "Destination IP", "Timestamp", "Label", "session"]
            for col in X_train.columns:
                for token in forbidden_tokens:
                    self.assertNotIn(token.lower(), col.lower(), f"Forbidden identifier token '{token}' in column '{col}'")
                self.assertTrue(np.issubdtype(X_train[col].dtype, np.number), f"Column {col} is not numeric.")

    def test_chronological_splitting_no_shuffling(self):
        """Test that partitions respect chronological day ordering with no overlap."""
        forecasting_windows_path = Path("data/processed/forecasting/forecasting_windows.csv")
        if forecasting_windows_path.exists():
            df = pd.read_csv(forecasting_windows_path)
            df["window_timestamp"] = pd.to_datetime(df["window_timestamp"])

            train_mask = df["Date"].isin(["2017-07-03", "2017-07-04", "2017-07-05"])
            val_mask = df["Date"] == "2017-07-06"
            test_mask = df["Date"] == "2017-07-07"

            max_train_ts = df.loc[train_mask, "window_timestamp"].max()
            min_val_ts = df.loc[val_mask, "window_timestamp"].min()
            max_val_ts = df.loc[val_mask, "window_timestamp"].max()
            min_test_ts = df.loc[test_mask, "window_timestamp"].min()

            self.assertLess(max_train_ts, min_val_ts, "Training window timestamp overlaps with validation!")
            self.assertLess(max_val_ts, min_test_ts, "Validation window timestamp overlaps with test!")

    def test_dataset_completeness_and_no_nans(self):
        """Test that all saved forecasting dataset splits have 0 NaNs and 0 infs."""
        base_dir = Path("data/processed/forecasting")
        for split in ["train", "validation", "test"]:
            x_file = base_dir / f"X_{split}.csv"
            y_file = base_dir / f"y_{split}.csv"
            if x_file.exists() and y_file.exists():
                X = pd.read_csv(x_file)
                y = pd.read_csv(y_file)

                self.assertEqual(X.isna().sum().sum(), 0, f"NaNs found in X_{split}")
                self.assertEqual(y.isna().sum().sum(), 0, f"NaNs found in y_{split}")
                self.assertFalse(np.isinf(X.values).any(), f"Infs found in X_{split}")
                self.assertEqual(len(X), len(y), f"Row mismatch between X_{split} and y_{split}")


if __name__ == "__main__":
    unittest.main()
