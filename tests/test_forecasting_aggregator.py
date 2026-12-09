"""
Unit and Integration Tests for Forecasting Aggregator and CSV Upload Endpoint.

Tests all aspects of Phase 6.3B:
1. Column validation, whitespace stripping, and alias normalization
2. Ambiguous and duplicate alias rejection
3. Numeric cleaning and file-median imputation for Flow Packets/s
4. Duplicate flow row preservation
5. Timestamp parsing (dayfirst, mixed formats, timezone normalization)
6. 60-second window aggregation and chronological ordering
7. 3-window runtime lookahead formulation without future leak
8. Gap detection, history reset, and gap recovery
9. Multi-file session isolation
10. Feature count, formula correctness, and exact 29-feature ordering
11. Flask POST /api/forecast/upload route handling (success, errors, service unavailable)
"""

import io
import os
import json
import unittest
from unittest.mock import patch
from pathlib import Path
import numpy as np
import pandas as pd

from src.data.forecasting_aggregator import ForecastingAggregator
from src.app import create_app
from src.config import Config, TestingConfig
from src.app.services import ForecastingService, DetectionService


class TestForecastingAggregator(unittest.TestCase):
    """Unit tests for ForecastingAggregator data transformation and validation."""

    def setUp(self):
        self.aggregator = ForecastingAggregator(window_size_seconds=60)

    def _create_minimal_valid_flow(
        self,
        timestamp: str,
        fwd_pkts: float = 10.0,
        bwd_pkts: float = 5.0,
        fwd_bytes: float = 1000.0,
        bwd_bytes: float = 500.0,
        duration: float = 100000.0,
        packet_rate: float = 150.0,
        syn: float = 1.0,
        rst: float = 0.0,
        psh: float = 2.0,
        dst_port: str = "80",
        src_ip: str = "192.168.1.10",
        dst_ip: str = "10.0.0.1"
    ) -> dict:
        """Helper to create a single flow record with canonical CICIDS2017 columns."""
        return {
            "Timestamp": timestamp,
            "Flow Duration": duration,
            "Total Fwd Packets": fwd_pkts,
            "Total Backward Packets": bwd_pkts,
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": bwd_bytes,
            "Flow Packets/s": packet_rate,
            "SYN Flag Count": syn,
            "RST Flag Count": rst,
            "PSH Flag Count": psh,
            "Destination Port": dst_port,
            "Source IP": src_ip,
            "Destination IP": dst_ip
        }

    def _create_3_window_dataframe(self) -> pd.DataFrame:
        """Helper to create 3 consecutive 60s windows with 2 flows per window."""
        flows = []
        # Window 1: 07/07/2017 09:00:10 and 09:00:40 -> 09:00:00
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:00:10", fwd_pkts=10, bwd_pkts=5, packet_rate=100.0))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:00:40", fwd_pkts=20, bwd_pkts=10, packet_rate=200.0))

        # Window 2: 07/07/2017 09:01:15 and 09:01:45 -> 09:01:00
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:01:15", fwd_pkts=15, bwd_pkts=5, packet_rate=150.0))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:01:45", fwd_pkts=25, bwd_pkts=15, packet_rate=250.0))

        # Window 3: 07/07/2017 09:02:05 and 09:02:50 -> 09:02:00
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:02:05", fwd_pkts=30, bwd_pkts=20, packet_rate=300.0))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:02:50", fwd_pkts=40, bwd_pkts=30, packet_rate=400.0))

        return pd.DataFrame(flows)

    # --- 1. Input Validation & Aliases ---

    def test_canonical_header_accepted(self):
        """Verify standard canonical CICIDS2017 header passes validation."""
        df = self._create_3_window_dataframe()
        norm_df = self.aggregator.validate_and_normalize_columns(df)
        for col in self.aggregator.MANDATORY_COLUMNS:
            self.assertIn(col, norm_df.columns)

    def test_leading_trailing_whitespace_stripped(self):
        """Verify column names with leading/trailing spaces are stripped and matched."""
        df = self._create_3_window_dataframe()
        df.columns = [" " + c + "  " for c in df.columns]
        norm_df = self.aggregator.validate_and_normalize_columns(df)
        for col in self.aggregator.MANDATORY_COLUMNS:
            self.assertIn(col, norm_df.columns)

    def test_safe_aliases_mapped(self):
        """Verify supported unambiguous aliases are properly renamed to canonical names."""
        df = self._create_3_window_dataframe()
        rename_dict = {
            "Destination Port": "dst_port",
            "Source IP": "src_ip",
            "Destination IP": "dst_ip",
            "Flow Duration": "flow_duration",
            "Total Fwd Packets": "tot_fwd_pkts",
            "Total Backward Packets": "tot_bwd_pkts",
            "Total Length of Fwd Packets": "total_fwd_bytes",
            "Total Length of Bwd Packets": "total_bwd_bytes",
            "Flow Packets/s": "flow_packets_s",
            "SYN Flag Count": "syn_flags",
            "RST Flag Count": "rst_flags",
            "PSH Flag Count": "psh_flags",
            "Timestamp": "timestamp"
        }
        df = df.rename(columns=rename_dict)
        norm_df = self.aggregator.validate_and_normalize_columns(df)
        for col in self.aggregator.MANDATORY_COLUMNS:
            self.assertIn(col, norm_df.columns)

    def test_missing_required_column_raises_error(self):
        """Verify missing any of the 13 mandatory columns raises ValueError."""
        df = self._create_3_window_dataframe()
        df = df.drop(columns=["Flow Duration"])
        with self.assertRaises(ValueError) as ctx:
            self.aggregator.validate_and_normalize_columns(df)
        self.assertIn("Missing 1 required mandatory column(s)", str(ctx.exception))
        self.assertIn("Flow Duration", str(ctx.exception))

    def test_missing_flow_packets_s_raises_error(self):
        """Verify missing Flow Packets/s raises ValueError rather than synthesizing."""
        df = self._create_3_window_dataframe()
        df = df.drop(columns=["Flow Packets/s"])
        with self.assertRaises(ValueError) as ctx:
            self.aggregator.validate_and_normalize_columns(df)
        self.assertIn("Flow Packets/s", str(ctx.exception))

    def test_ambiguous_alias_rejected(self):
        """Verify ambiguous single-word column names are strictly rejected."""
        ambiguous_cases = ["Duration", "Time", "Bytes", "Packets", "Port", "IP", "Rate"]
        for amb in ambiguous_cases:
            df = self._create_3_window_dataframe()
            df = df.rename(columns={"Flow Duration": amb})
            with self.assertRaises(ValueError) as ctx:
                self.aggregator.validate_and_normalize_columns(df)
            self.assertIn("Ambiguous column name", str(ctx.exception))

    def test_duplicate_alias_mapping_rejected(self):
        """Verify providing both canonical name and an alias for the same metric raises ValueError."""
        df = self._create_3_window_dataframe()
        df["dst_port"] = df["Destination Port"]
        with self.assertRaises(ValueError) as ctx:
            self.aggregator.validate_and_normalize_columns(df)
        self.assertIn("Duplicate column mapping detected", str(ctx.exception))

    def test_optional_label_column_ignored(self):
        """Verify presence of Label column does not affect feature output or leak into features."""
        df = self._create_3_window_dataframe()
        df["Label"] = ["BENIGN", "DDoS", "BENIGN", "BENIGN", "DDoS", "DDoS"]
        feat_df, diag = self.aggregator.process_dataframe(df)
        self.assertEqual(len(feat_df.columns), 29)
        self.assertNotIn("Label", feat_df.columns)
        self.assertNotIn("Is_Attack", feat_df.columns)

    def test_extra_columns_ignored(self):
        """Verify extra non-standard columns (e.g., Flow ID, Protocol) are ignored cleanly."""
        df = self._create_3_window_dataframe()
        df["Flow ID"] = ["1", "2", "3", "4", "5", "6"]
        df["Protocol"] = [6, 6, 17, 6, 6, 17]
        feat_df, diag = self.aggregator.process_dataframe(df)
        self.assertEqual(len(feat_df.columns), 29)
        self.assertNotIn("Flow ID", feat_df.columns)
        self.assertNotIn("Protocol", feat_df.columns)

    # --- 2. Numeric Cleaning & Imputation ---

    def test_flow_packets_s_median_imputation(self):
        """Verify +/-inf and NaN in Flow Packets/s are replaced with file median of finite values."""
        df = self._create_3_window_dataframe()
        # Set values to: 100, 200, inf, -inf, NaN, 300
        # Finite values: 100, 200, 300 -> median is 200.0
        df.loc[2, "Flow Packets/s"] = np.inf
        df.loc[3, "Flow Packets/s"] = -np.inf
        df.loc[4, "Flow Packets/s"] = np.nan
        df.loc[5, "Flow Packets/s"] = 300.0

        clean_df, median_rate = self.aggregator.clean_flow_metrics(df)
        self.assertEqual(median_rate, 200.0)
        self.assertTrue(np.isfinite(clean_df["Flow Packets/s"]).all())
        self.assertEqual(clean_df.loc[2, "Flow Packets/s"], 200.0)
        self.assertEqual(clean_df.loc[3, "Flow Packets/s"], 200.0)
        self.assertEqual(clean_df.loc[4, "Flow Packets/s"], 200.0)

    def test_flow_packets_s_all_invalid_fallback_zero(self):
        """Verify that if all Flow Packets/s values are invalid, fallback is 0.0."""
        df = self._create_3_window_dataframe()
        df["Flow Packets/s"] = [np.inf, -np.inf, np.nan, "invalid", np.inf, np.nan]
        clean_df, median_rate = self.aggregator.clean_flow_metrics(df)
        self.assertEqual(median_rate, 0.0)
        self.assertTrue(np.isfinite(clean_df["Flow Packets/s"]).all())
        self.assertTrue((clean_df["Flow Packets/s"] == 0.0).all())

    def test_duplicate_flow_rows_preserved(self):
        """Verify identical duplicate flow rows are preserved and contribute to aggregations."""
        df = self._create_3_window_dataframe()
        # Duplicate row 0
        df_with_dup = pd.concat([df, df.iloc[[0]]], ignore_index=True)
        # Window 1 should now have 3 flows instead of 2
        feat_df, diag = self.aggregator.process_dataframe(df_with_dup)
        self.assertEqual(diag["raw_rows"], 7)
        self.assertEqual(diag["valid_rows"], 7)
        # At window 3 (index 0 of features), prev2 is window 1
        # Window 1 flow_count_lag2 should be 3.0
        self.assertEqual(feat_df.loc[0, "flow_count_lag2"], 3.0)

    # --- 3. Timestamp Handling ---

    def test_timestamp_dayfirst_and_mixed_formats(self):
        """Verify dayfirst=True correctly parses DD/MM/YYYY vs MM/DD/YYYY and mixed second/minute precision."""
        # '07/04/2017' should be April 7th with dayfirst=True, not July 4th
        df = self._create_3_window_dataframe()
        df.loc[0, "Timestamp"] = "07/04/2017 09:00:10"
        df.loc[1, "Timestamp"] = "07/04/2017 09:00"      # No seconds format
        df.loc[2, "Timestamp"] = "07/04/2017 09:01:15"
        df.loc[3, "Timestamp"] = "07/04/2017 09:01"
        df.loc[4, "Timestamp"] = "07/04/2017 09:02:05"
        df.loc[5, "Timestamp"] = "07/04/2017 09:02:50"

        parsed_df = self.aggregator.parse_timestamps(df)
        self.assertEqual(parsed_df.loc[0, "Parsed_Timestamp"].day, 7)
        self.assertEqual(parsed_df.loc[0, "Parsed_Timestamp"].month, 4)
        self.assertEqual(len(parsed_df), 6)

    def test_invalid_timestamps_dropped(self):
        """Verify rows with unparseable timestamps (NaT) are dropped without crashing."""
        df = self._create_3_window_dataframe()
        df.loc[0, "Timestamp"] = "INVALID_DATE_STRING"
        parsed_df = self.aggregator.parse_timestamps(df)
        self.assertEqual(len(parsed_df), 5)

    def test_timezone_normalization(self):
        """Verify timezone-aware timestamps are converted to UTC and normalized to naive timestamps."""
        df = self._create_3_window_dataframe()
        df["Timestamp"] = [
            "2017-07-07T09:00:10+02:00",
            "2017-07-07T09:00:40+02:00",
            "2017-07-07T09:01:15+02:00",
            "2017-07-07T09:01:45+02:00",
            "2017-07-07T09:02:05+02:00",
            "2017-07-07T09:02:50+02:00"
        ]
        parsed_df = self.aggregator.parse_timestamps(df)
        self.assertIsNone(parsed_df["Parsed_Timestamp"].dt.tz)
        # 09:00+02:00 in UTC is 07:00
        self.assertEqual(parsed_df.loc[0, "Parsed_Timestamp"].hour, 7)

    def test_mixed_naive_and_tz_timestamps_rejected(self):
        """Verify mixing naive and timezone-aware timestamps raises ValueError rather than mutating."""
        df = self._create_3_window_dataframe()
        df.loc[0, "Timestamp"] = "2017-07-07 09:00:10"
        df.loc[1, "Timestamp"] = "2017-07-07T09:00:40+02:00"
        with self.assertRaises(ValueError) as ctx:
            self.aggregator.parse_timestamps(df)
        self.assertIn("Mixed timezones detected", str(ctx.exception))

    # --- 4. Window Construction & Gap Handling ---

    def test_exact_3_consecutive_windows_produces_single_forecast(self):
        """Verify 3 consecutive windows produce exactly 1 valid 29-feature forecasting vector."""
        df = self._create_3_window_dataframe()
        feat_df, diag = self.aggregator.process_dataframe(df)
        self.assertEqual(len(feat_df), 1)
        self.assertEqual(len(feat_df.columns), 29)
        self.assertEqual(diag["windows_aggregated"], 3)
        self.assertEqual(diag["valid_samples"], 1)
        self.assertEqual(diag["gaps_detected"], 0)

    def test_insufficient_history_raises_error(self):
        """Verify fewer than 3 windows raises descriptive ValueError."""
        df = self._create_3_window_dataframe().iloc[:4]  # Only windows 1 and 2
        with self.assertRaises(ValueError) as ctx:
            self.aggregator.process_dataframe(df)
        self.assertIn("Insufficient temporal windows: Aggregated 2 window(s)", str(ctx.exception))
        self.assertIn("At least 3 consecutive 60-second windows", str(ctx.exception))

    def test_gap_in_traffic_resets_history(self):
        """Verify a missing 60s window (gap) prevents sample formulation."""
        # Windows at 09:00, 09:02, 09:03 (missing 09:01)
        flows = [
            self._create_minimal_valid_flow("07/07/2017 09:00:10"),
            self._create_minimal_valid_flow("07/07/2017 09:02:10"),
            self._create_minimal_valid_flow("07/07/2017 09:03:10")
        ]
        df = pd.DataFrame(flows)
        with self.assertRaises(ValueError) as ctx:
            self.aggregator.process_dataframe(df)
        self.assertIn("Unable to generate valid forecasting features", str(ctx.exception))
        self.assertIn("gap(s) detected", str(ctx.exception))

    def test_gap_recovery_generates_samples_after_gap(self):
        """Verify that after a gap, 3 new consecutive windows successfully produce a valid sample."""
        flows = []
        # Group 1: 09:00, 09:01, 09:02 (valid sample at 09:02)
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:00:10"))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:01:10"))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:02:10"))

        # Gap: no 09:03, 09:04

        # Group 2: 09:05, 09:06, 09:07 (valid sample at 09:07)
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:05:10"))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:06:10"))
        flows.append(self._create_minimal_valid_flow("07/07/2017 09:07:10"))

        df = pd.DataFrame(flows)
        feat_df, diag = self.aggregator.process_dataframe(df)
        self.assertEqual(len(feat_df), 2)
        self.assertEqual(diag["windows_aggregated"], 6)
        self.assertEqual(diag["valid_samples"], 2)
        self.assertEqual(diag["gaps_detected"], 1)

    def test_multi_session_isolation(self):
        """Verify multi-file processing does not bridge windows across separate files."""
        # File 1 has 2 windows; File 2 has 2 windows
        # Together they have 4 windows, but neither has 3 consecutive windows
        f1_flows = [
            self._create_minimal_valid_flow("07/07/2017 09:00:10"),
            self._create_minimal_valid_flow("07/07/2017 09:01:10")
        ]
        f2_flows = [
            self._create_minimal_valid_flow("07/07/2017 09:02:10"),
            self._create_minimal_valid_flow("07/07/2017 09:03:10")
        ]

        df1 = pd.DataFrame(f1_flows)
        df2 = pd.DataFrame(f2_flows)

        # Neither should succeed individually
        with self.assertRaises(ValueError):
            self.aggregator.process_dataframe(df1, session_id="file1")
        with self.assertRaises(ValueError):
            self.aggregator.process_dataframe(df2, session_id="file2")

    # --- 5. Feature Correctness & Formulas ---

    def test_exact_feature_formulas_and_deltas(self):
        """Verify exact manual values for base, lag1, lag2, and delta features."""
        flows = [
            # W0 (prev2): 09:00:00 - flow_count=1, total_fwd_pkts=10, packet_rate=50, syn=1, dest_port=80
            self._create_minimal_valid_flow(
                "07/07/2017 09:00:10", fwd_pkts=10, packet_rate=50.0, syn=1.0, dst_port="80"
            ),
            # W1 (prev1): 09:01:00 - flow_count=2, total_fwd_pkts=25, packet_rate=150, syn=3, dest_port=80, 443
            self._create_minimal_valid_flow(
                "07/07/2017 09:01:10", fwd_pkts=10, packet_rate=100.0, syn=1.0, dst_port="80"
            ),
            self._create_minimal_valid_flow(
                "07/07/2017 09:01:20", fwd_pkts=15, packet_rate=200.0, syn=2.0, dst_port="443"
            ),
            # W2 (curr): 09:02:00 - flow_count=1, total_fwd_pkts=30, packet_rate=300, syn=5, dest_port=8080
            self._create_minimal_valid_flow(
                "07/07/2017 09:02:10", fwd_pkts=30, packet_rate=300.0, syn=5.0, dst_port="8080"
            )
        ]
        df = pd.DataFrame(flows)
        feat_df, diag = self.aggregator.process_dataframe(df)
        self.assertEqual(len(feat_df), 1)
        row = feat_df.iloc[0]

        # Current (W2)
        self.assertEqual(row["flow_count"], 1.0)
        self.assertEqual(row["mean_packet_rate"], 300.0)
        self.assertEqual(row["unique_dest_ports"], 1.0)
        self.assertEqual(row["syn_flag_count"], 5.0)

        # Lag 1 (W1)
        self.assertEqual(row["flow_count_lag1"], 2.0)
        self.assertEqual(row["mean_packet_rate_lag1"], 150.0)  # (100 + 200) / 2
        self.assertEqual(row["unique_dest_ports_lag1"], 2.0)   # 80 and 443
        self.assertEqual(row["syn_flag_count_lag1"], 3.0)      # 1 + 2

        # Lag 2 (W0)
        self.assertEqual(row["flow_count_lag2"], 1.0)
        self.assertEqual(row["mean_packet_rate_lag2"], 50.0)
        self.assertEqual(row["unique_dest_ports_lag2"], 1.0)   # 80
        self.assertEqual(row["syn_flag_count_lag2"], 1.0)

        # Deltas: W2 - W1
        self.assertEqual(row["flow_count_delta_1"], 1.0 - 2.0)          # -1.0
        self.assertEqual(row["packet_rate_delta_1"], 300.0 - 150.0)     # +150.0
        self.assertEqual(row["unique_ports_delta_1"], 1.0 - 2.0)        # -1.0

    def test_exact_29_feature_ordering_matches_frozen_manifest(self):
        """Verify the 29 column names and ordering match forecasting_model_metadata.json exactly."""
        meta_path = Path("models/saved_models/forecasting/forecasting_model_metadata.json")
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        expected_names = meta["feature_names"]

        df = self._create_3_window_dataframe()
        feat_df, _ = self.aggregator.process_dataframe(df)

        self.assertEqual(list(feat_df.columns), expected_names)
        self.assertEqual(len(feat_df.columns), 29)


class TestForecastUploadRoute(unittest.TestCase):
    """Integration tests for POST /api/forecast/upload route in Flask."""

    def setUp(self):
        self.app = create_app(Config)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def _create_3_window_csv_bytes(self) -> io.BytesIO:
        """Creates a valid 3-window CSV in memory."""
        agg = ForecastingAggregator()
        flows = []
        flows.append({
            "Timestamp": "07/07/2017 09:00:10", "Flow Duration": 100000, "Total Fwd Packets": 10,
            "Total Backward Packets": 5, "Total Length of Fwd Packets": 1000, "Total Length of Bwd Packets": 500,
            "Flow Packets/s": 100, "SYN Flag Count": 1, "RST Flag Count": 0, "PSH Flag Count": 1,
            "Destination Port": "80", "Source IP": "192.168.1.1", "Destination IP": "10.0.0.1"
        })
        flows.append({
            "Timestamp": "07/07/2017 09:01:10", "Flow Duration": 100000, "Total Fwd Packets": 15,
            "Total Backward Packets": 8, "Total Length of Fwd Packets": 1500, "Total Length of Bwd Packets": 800,
            "Flow Packets/s": 150, "SYN Flag Count": 2, "RST Flag Count": 0, "PSH Flag Count": 1,
            "Destination Port": "443", "Source IP": "192.168.1.2", "Destination IP": "10.0.0.2"
        })
        flows.append({
            "Timestamp": "07/07/2017 09:02:10", "Flow Duration": 100000, "Total Fwd Packets": 20,
            "Total Backward Packets": 10, "Total Length of Fwd Packets": 2000, "Total Length of Bwd Packets": 1000,
            "Flow Packets/s": 200, "SYN Flag Count": 3, "RST Flag Count": 0, "PSH Flag Count": 2,
            "Destination Port": "8080", "Source IP": "192.168.1.3", "Destination IP": "10.0.0.3"
        })
        df = pd.DataFrame(flows)
        csv_buf = io.BytesIO()
        df.to_csv(csv_buf, index=False)
        csv_buf.seek(0)
        return csv_buf

    def test_forecast_upload_valid_csv(self):
        """Verify successful CSV upload returns 200 OK with correct prediction schema and diagnostics."""
        csv_buf = self._create_3_window_csv_bytes()
        data = {
            "file": (csv_buf, "traffic_sample.csv")
        }
        res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        json_data = res.get_json()
        self.assertEqual(json_data["status"], "success")
        self.assertEqual(json_data["count"], 1)
        self.assertEqual(json_data["applied_threshold"], 0.12)
        self.assertIn("diagnostics", json_data)
        self.assertIn("latest_forecast", json_data)
        self.assertIn("predictions", json_data)

        # Check latest_forecast structure
        lf = json_data["latest_forecast"]
        self.assertIn("attack_forecast", lf)
        self.assertIn("predicted_label", lf)
        self.assertIn("attack_probability", lf)
        self.assertIn("window_timestamp", lf)
        self.assertEqual(lf["forecast_target_window"], "next_chronological_60s_window")

        # Privacy check: NO IP addresses in output
        dumped = json.dumps(json_data)
        self.assertNotIn("192.168.1", dumped)
        self.assertNotIn("10.0.0", dumped)

    def test_forecast_upload_missing_file_field(self):
        """Verify POST /api/forecast/upload returns 400 when file field is missing."""
        res = self.client.post("/api/forecast/upload", data={}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        json_data = res.get_json()
        self.assertEqual(json_data["error_type"], "ValidationError")
        self.assertIn("No file part in request", json_data["message"])

    def test_forecast_upload_empty_filename(self):
        """Verify POST /api/forecast/upload returns 400 when empty filename is sent."""
        data = {
            "file": (io.BytesIO(b""), "")
        }
        res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        json_data = res.get_json()
        self.assertEqual(json_data["error_type"], "ValidationError")

    def test_forecast_upload_invalid_extension(self):
        """Verify POST /api/forecast/upload returns 400 for non-.csv files."""
        data = {
            "file": (io.BytesIO(b"fake data"), "traffic.pcap")
        }
        res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        json_data = res.get_json()
        self.assertEqual(json_data["error_type"], "ValidationError")
        self.assertIn("Only .csv files are supported", json_data["message"])

    def test_forecast_upload_insufficient_windows(self):
        """Verify POST /api/forecast/upload returns 400 when CSV has fewer than 3 windows."""
        flows = [{
            "Timestamp": "07/07/2017 09:00:10", "Flow Duration": 100000, "Total Fwd Packets": 10,
            "Total Backward Packets": 5, "Total Length of Fwd Packets": 1000, "Total Length of Bwd Packets": 500,
            "Flow Packets/s": 100, "SYN Flag Count": 1, "RST Flag Count": 0, "PSH Flag Count": 1,
            "Destination Port": "80", "Source IP": "192.168.1.1", "Destination IP": "10.0.0.1"
        }]
        df = pd.DataFrame(flows)
        csv_buf = io.BytesIO()
        df.to_csv(csv_buf, index=False)
        csv_buf.seek(0)

        data = {"file": (csv_buf, "insufficient.csv")}
        res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        json_data = res.get_json()
        self.assertEqual(json_data["error_type"], "ValidationError")
        self.assertIn("Insufficient temporal windows", json_data["message"])

    def test_forecast_upload_unloaded_model_returns_503(self):
        """Verify POST /api/forecast/upload returns 503 when forecasting service is unready."""
        with self.app.app_context():
            # Temporarily simulate unready service
            original_service = self.app.forecasting_service
            self.app.forecasting_service = ForecastingService(predictor=None)
            try:
                csv_buf = self._create_3_window_csv_bytes()
                data = {"file": (csv_buf, "sample.csv")}
                res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
                self.assertEqual(res.status_code, 503)
                json_data = res.get_json()
                self.assertEqual(json_data["error_type"], "ServiceUnavailable")
            finally:
                self.app.forecasting_service = original_service

    def test_legacy_forecast_and_detect_regression(self):
        """Confirm existing JSON-based /api/forecast and /api/detect endpoints remain fully operational."""
        # 1. Test /api/forecast still works
        valid_window = {
            "flow_count": 10.0, "total_fwd_bytes": 1000.0, "total_bwd_bytes": 500.0,
            "total_fwd_packets": 20.0, "total_bwd_packets": 10.0, "mean_flow_duration": 50000.0,
            "max_flow_duration": 100000.0, "mean_packet_rate": 150.0, "syn_flag_count": 2.0,
            "rst_flag_count": 0.0, "psh_flag_count": 1.0, "unique_dest_ports": 5.0,
            "unique_src_ips": 3.0, "unique_dest_ips": 4.0, "flow_count_lag1": 8.0,
            "total_fwd_bytes_lag1": 800.0, "total_bwd_bytes_lag1": 400.0, "mean_packet_rate_lag1": 120.0,
            "syn_flag_count_lag1": 1.0, "rst_flag_count_lag1": 0.0, "unique_dest_ports_lag1": 4.0,
            "unique_src_ips_lag1": 2.0, "flow_count_lag2": 6.0, "mean_packet_rate_lag2": 100.0,
            "syn_flag_count_lag2": 0.0, "unique_dest_ports_lag2": 3.0, "flow_count_delta_1": 2.0,
            "packet_rate_delta_1": 30.0, "unique_ports_delta_1": 1.0
        }
        res_fc = self.client.post("/api/forecast", json={"window": valid_window})
        self.assertEqual(res_fc.status_code, 200)

        # 2. Test /api/health still works and reports healthy
        res_health = self.client.get("/api/health")
        self.assertEqual(res_health.status_code, 200)
        self.assertEqual(res_health.get_json()["status"], "healthy")

    # --- Phase 6.3B.2 Security & Upload Limit Tests ---

    def test_upload_exceeding_max_content_length_returns_413(self):
        """Verify request exceeding 128 MiB receives HTTP 413 with exact JSON error structure."""
        # Use WSGI CONTENT_LENGTH header override to test 128 MiB limit without allocating 128 MB RAM
        oversized_length = 129 * 1024 * 1024  # 129 MiB > 128 MiB
        csv_buf = self._create_3_window_csv_bytes()
        res = self.client.post(
            "/api/forecast/upload",
            data={"file": (csv_buf, "oversized.csv")},
            content_type="multipart/form-data",
            environ_overrides={"CONTENT_LENGTH": str(oversized_length)}
        )
        self.assertEqual(res.status_code, 413)

        json_data = res.get_json()
        self.assertIsNotNone(json_data)
        self.assertEqual(json_data["status"], "error")
        self.assertEqual(json_data["error_type"], "PayloadTooLarge")
        self.assertEqual(json_data["message"], "Uploaded file exceeds the maximum allowed size (128 MiB).")

    def test_oversized_upload_no_temporary_files_retained(self):
        """Verify oversized request (413) leaves no temporary files behind in the system."""
        captured_paths = []
        orig_named_temp = __import__("tempfile").NamedTemporaryFile

        def spy_temp(*args, **kwargs):
            f = orig_named_temp(*args, **kwargs)
            captured_paths.append(f.name)
            return f

        with patch("src.app.routes.tempfile.NamedTemporaryFile", side_effect=spy_temp):
            csv_buf = self._create_3_window_csv_bytes()
            res = self.client.post(
                "/api/forecast/upload",
                data={"file": (csv_buf, "oversized.csv")},
                content_type="multipart/form-data",
                environ_overrides={"CONTENT_LENGTH": str(129 * 1024 * 1024)}
            )
            self.assertEqual(res.status_code, 413)
            # Route handler should not have created any temp files
            self.assertEqual(len(captured_paths), 0)
            for p in captured_paths:
                self.assertFalse(os.path.exists(p))

    def test_real_friday_ddos_91mb_file_upload_succeeds(self):
        """Verify actual 91.65 MB Friday DDoS dataset file uploads and infers successfully."""
        real_ddos_path = os.path.join(
            os.path.dirname(__file__), "..", "data", "raw",
            "GeneratedLabelledFlows", "TrafficLabelling",
            "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
        )
        if not os.path.exists(real_ddos_path):
            self.skipTest(f"Real DDoS dataset file not found at {real_ddos_path}")

        file_size = os.path.getsize(real_ddos_path)
        self.assertGreater(file_size, 90 * 1024 * 1024, "Expected file > 90 MiB")
        self.assertLess(file_size, 128 * 1024 * 1024, "Expected file < 128 MiB")

        with open(real_ddos_path, "rb") as f:
            res = self.client.post(
                "/api/forecast/upload",
                data={"file": (f, "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")},
                content_type="multipart/form-data"
            )
        self.assertEqual(res.status_code, 200)
        json_data = res.get_json()
        self.assertIsNotNone(json_data)
        self.assertEqual(json_data["status"], "success")
        self.assertGreater(json_data["count"], 0)
        self.assertEqual(json_data["applied_threshold"], 0.12)
        self.assertIn("predictions", json_data)
        self.assertEqual(len(json_data["predictions"]), json_data["count"])

    def test_temp_file_cleanup_on_success_and_failure(self):
        """Verify temporary files are deterministically deleted on 200, 400, and 500 responses."""
        captured_paths = []
        orig_named_temp = __import__("tempfile").NamedTemporaryFile

        def spy_temp(*args, **kwargs):
            f = orig_named_temp(*args, **kwargs)
            captured_paths.append(f.name)
            return f

        with patch("src.app.routes.tempfile.NamedTemporaryFile", side_effect=spy_temp):
            # 1. Success case (200 OK)
            csv_ok = self._create_3_window_csv_bytes()
            res_200 = self.client.post("/api/forecast/upload", data={"file": (csv_ok, "ok.csv")}, content_type="multipart/form-data")
            self.assertEqual(res_200.status_code, 200)
            self.assertFalse(os.path.exists(captured_paths[-1]))

            # 2. ValueError case (400 Bad Request)
            res_400 = self.client.post("/api/forecast/upload", data={"file": (io.BytesIO(b"bad,csv\n1,2"), "bad.csv")}, content_type="multipart/form-data")
            self.assertEqual(res_400.status_code, 400)
            self.assertFalse(os.path.exists(captured_paths[-1]))

            # 3. Exception case (500 Internal Error)
            with patch("src.data.forecasting_aggregator.ForecastingAggregator.process_csv", side_effect=RuntimeError("Simulated failure")):
                res_500 = self.client.post("/api/forecast/upload", data={"file": (self._create_3_window_csv_bytes(), "crash.csv")}, content_type="multipart/form-data")
                self.assertEqual(res_500.status_code, 500)
                self.assertFalse(os.path.exists(captured_paths[-1]))

    def test_detect_endpoint_unaffected_by_upload_limit(self):
        """Verify existing detection model endpoint continues to function under MAX_CONTENT_LENGTH."""
        # Query /api/detect with 70 required features
        flow_features = {f"Feature_{i}": 0.0 for i in range(70)}
        # Set Destination Port and Flow Duration to valid CICIDS2017 feature names
        if hasattr(self.app.detection_service.predictor, "expected_features"):
            det_feats = self.app.detection_service.predictor.expected_features
            flow_features = {f: 1.0 for f in det_feats}

        res = self.client.post("/api/detect", json={"flow": flow_features})
        self.assertEqual(res.status_code, 200)
        json_data = res.get_json()
        self.assertEqual(json_data["status"], "success")
        self.assertEqual(json_data["count"], 1)


if __name__ == "__main__":
    unittest.main()
