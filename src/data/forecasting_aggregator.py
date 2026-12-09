"""
Forecasting Aggregator for CICIDS2017 Flow Data.

Converts raw network-flow CSV data into the exact 29-feature chronological
temporal representations required by the frozen 1-minute attack forecasting model.

Key Constraints:
- 13 mandatory canonical source columns strictly validated.
- Strict safe aliases supported; ambiguous single-word aliases rejected.
- File-median imputation for Flow Packets/s (with 0.0 fallback).
- Duplicate flow rows preserved (not deduplicated).
- Consecutive 60-second window flooring with dayfirst=True and mixed datetime parsing.
- Session isolation: each CSV is an independent session; gaps where delta_t != 60s reset history.
- Runtime lookahead formulation: requires 3 consecutive historical windows (W_(t-2), W_(t-1), W_t)
  to forecast unobserved future window W_(t+1). No future window required at inference.
- Exact 29-column ordering matching frozen model feature manifest.
- No raw IP addresses or target labels used as predictors.
"""

from typing import Dict, Any, List, Tuple, Union, Optional
from pathlib import Path
import io
import logging
import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)


class ForecastingAggregator:
    """
    Batch CSV ingestion and temporal feature aggregator for the 1-minute
    network attack forecasting model.
    """

    MANDATORY_COLUMNS: List[str] = [
        "Timestamp",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "Flow Packets/s",
        "SYN Flag Count",
        "RST Flag Count",
        "PSH Flag Count",
        "Destination Port",
        "Source IP",
        "Destination IP"
    ]

    BASE_FEATURE_NAMES: List[str] = [
        "flow_count",
        "total_fwd_bytes",
        "total_bwd_bytes",
        "total_fwd_packets",
        "total_bwd_packets",
        "mean_flow_duration",
        "max_flow_duration",
        "mean_packet_rate",
        "syn_flag_count",
        "rst_flag_count",
        "psh_flag_count",
        "unique_dest_ports",
        "unique_src_ips",
        "unique_dest_ips"
    ]

    LAG1_FEATURE_NAMES: List[str] = [
        "flow_count_lag1",
        "total_fwd_bytes_lag1",
        "total_bwd_bytes_lag1",
        "mean_packet_rate_lag1",
        "syn_flag_count_lag1",
        "rst_flag_count_lag1",
        "unique_dest_ports_lag1",
        "unique_src_ips_lag1"
    ]

    LAG2_FEATURE_NAMES: List[str] = [
        "flow_count_lag2",
        "mean_packet_rate_lag2",
        "syn_flag_count_lag2",
        "unique_dest_ports_lag2"
    ]

    DELTA_FEATURE_NAMES: List[str] = [
        "flow_count_delta_1",
        "packet_rate_delta_1",
        "unique_ports_delta_1"
    ]

    FEATURE_NAMES: List[str] = (
        BASE_FEATURE_NAMES +
        LAG1_FEATURE_NAMES +
        LAG2_FEATURE_NAMES +
        DELTA_FEATURE_NAMES
    )

    # Strict unambiguous aliases mapped to canonical names
    SAFE_COLUMN_ALIASES: Dict[str, str] = {
        # Destination Port
        "destination port": "Destination Port",
        "destination_port": "Destination Port",
        "dest_port": "Destination Port",
        "dst_port": "Destination Port",
        "dstport": "Destination Port",

        # Source IP
        "source ip": "Source IP",
        "source_ip": "Source IP",
        "src_ip": "Source IP",
        "srcip": "Source IP",

        # Destination IP
        "destination ip": "Destination IP",
        "destination_ip": "Destination IP",
        "dest_ip": "Destination IP",
        "dst_ip": "Destination IP",
        "dstip": "Destination IP",

        # Flow Duration
        "flow duration": "Flow Duration",
        "flow_duration": "Flow Duration",

        # Total Fwd Packets
        "total fwd packets": "Total Fwd Packets",
        "total_fwd_packets": "Total Fwd Packets",
        "tot_fwd_pkts": "Total Fwd Packets",
        "total_fwd_pkts": "Total Fwd Packets",

        # Total Backward Packets
        "total backward packets": "Total Backward Packets",
        "total_backward_packets": "Total Backward Packets",
        "total_bwd_packets": "Total Backward Packets",
        "tot_bwd_pkts": "Total Backward Packets",
        "total_bwd_pkts": "Total Backward Packets",

        # Total Length of Fwd Packets
        "total length of fwd packets": "Total Length of Fwd Packets",
        "total_length_of_fwd_packets": "Total Length of Fwd Packets",
        "total_length_fwd_packets": "Total Length of Fwd Packets",
        "totlen_fwd_pkts": "Total Length of Fwd Packets",
        "total_fwd_bytes": "Total Length of Fwd Packets",

        # Total Length of Bwd Packets
        "total length of bwd packets": "Total Length of Bwd Packets",
        "total_length_of_bwd_packets": "Total Length of Bwd Packets",
        "total_length_bwd_packets": "Total Length of Bwd Packets",
        "totlen_bwd_pkts": "Total Length of Bwd Packets",
        "total_bwd_bytes": "Total Length of Bwd Packets",

        # Flow Packets/s
        "flow packets/s": "Flow Packets/s",
        "flow packets / s": "Flow Packets/s",
        "flow_packets/s": "Flow Packets/s",
        "flow_packets_s": "Flow Packets/s",
        "flow_packets_sec": "Flow Packets/s",
        "flow_pkts_s": "Flow Packets/s",

        # SYN Flag Count
        "syn flag count": "SYN Flag Count",
        "syn_flag_count": "SYN Flag Count",
        "syn_flags": "SYN Flag Count",
        "syn_flag": "SYN Flag Count",

        # RST Flag Count
        "rst flag count": "RST Flag Count",
        "rst_flag_count": "RST Flag Count",
        "rst_flags": "RST Flag Count",
        "rst_flag": "RST Flag Count",

        # PSH Flag Count
        "psh flag count": "PSH Flag Count",
        "psh_flag_count": "PSH Flag Count",
        "psh_flags": "PSH Flag Count",
        "psh_flag": "PSH Flag Count",

        # Timestamp
        "timestamp": "Timestamp",
        "time_stamp": "Timestamp",
        "datetime": "Timestamp"
    }

    # Ambiguous single-word or generic terms that must be rejected
    AMBIGUOUS_COLUMN_NAMES = {
        "time", "duration", "bytes", "packets", "port", "ip",
        "flags", "rate", "count", "len", "length", "fwd", "bwd"
    }

    NUMERIC_METRIC_COLUMNS: List[str] = [
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "SYN Flag Count",
        "RST Flag Count",
        "PSH Flag Count"
    ]

    def __init__(self, window_size_seconds: int = 60):
        self.window_size_seconds = int(window_size_seconds)

    def validate_and_normalize_columns(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Validates column presence, strips whitespace, maps supported unambiguous aliases,
        rejects ambiguous aliases and duplicate mappings, and ensures all 13 canonical
        columns exist. Extra columns (such as Label) are preserved but never mapped as features.
        """
        # 1. Strip whitespace from original column names
        stripped_cols = [str(c).strip() for c in df.columns]
        df = df.copy()
        df.columns = stripped_cols

        # 2. Check for ambiguous single-word columns
        for col in stripped_cols:
            if col.lower() in self.AMBIGUOUS_COLUMN_NAMES:
                raise ValueError(
                    f"Ambiguous column name '{col}' rejected. Please provide canonical "
                    f"CICIDS2017 column names (e.g., 'Flow Duration', 'Total Fwd Packets', 'Destination Port')."
                )

        # 3. Map canonical names and supported aliases
        rename_map: Dict[str, str] = {}
        mapped_canonicals: Dict[str, str] = {}

        for col in stripped_cols:
            # Check exact match with canonical
            if col in self.MANDATORY_COLUMNS:
                canonical = col
            else:
                norm = col.lower()
                canonical = self.SAFE_COLUMN_ALIASES.get(norm)

            if canonical is not None:
                if canonical in mapped_canonicals and mapped_canonicals[canonical] != col:
                    raise ValueError(
                        f"Duplicate column mapping detected: Both '{mapped_canonicals[canonical]}' "
                        f"and '{col}' map to canonical column '{canonical}'."
                    )
                mapped_canonicals[canonical] = col
                if col != canonical:
                    rename_map[col] = canonical

        if rename_map:
            df = df.rename(columns=rename_map)

        # 4. Check for missing mandatory columns
        missing = [c for c in self.MANDATORY_COLUMNS if c not in df.columns]
        if missing:
            raise ValueError(
                f"Missing {len(missing)} required mandatory column(s): {missing}. "
                f"All 13 CICIDS2017 canonical columns must be present."
            )

        return df

    def clean_flow_metrics(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, float]:
        """
        Cleans flow metrics to numeric types:
        - Replaces +/-inf in Flow Packets/s with NaN and imputes using file median
          of finite values (fallback to 0.0 if all invalid).
        - Converts numerical flow metrics to float, replacing unparseable values with 0.0.
        - Preserves duplicate rows without dropping.
        """
        df = df.copy()

        # Clean Flow Packets/s
        pkt_series = pd.to_numeric(df["Flow Packets/s"], errors="coerce")
        pkt_series = pkt_series.replace([np.inf, -np.inf], np.nan)
        finite_mask = np.isfinite(pkt_series)
        if finite_mask.any():
            median_rate = float(pkt_series[finite_mask].median())
        else:
            median_rate = 0.0
        df["Flow Packets/s"] = pkt_series.fillna(median_rate).astype(np.float64)

        # Clean other numerical flow metrics
        for col in self.NUMERIC_METRIC_COLUMNS:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0).astype(np.float64)

        # Destination Port, Source IP, Destination IP
        df["Destination Port"] = df["Destination Port"].astype(str).str.strip()
        df["Source IP"] = df["Source IP"].astype(str).str.strip()
        df["Destination IP"] = df["Destination IP"].astype(str).str.strip()

        return df, median_rate

    def parse_timestamps(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Parses timestamps with dayfirst=True and mixed datetime format.
        Converts timezone-aware timestamps to UTC and normalizes to naive timestamps.
        Floors timestamps to window_size_seconds windows and sorts chronologically.
        Drops rows with invalid (NaT) timestamps.
        """
        df = df.copy()
        ts_clean = df["Timestamp"].astype(str).str.strip()
        parsed_ts = pd.to_datetime(ts_clean, dayfirst=True, format="mixed", errors="coerce")

        # Normalize timezone-aware series to UTC then strip timezone awareness
        if parsed_ts.dt.tz is not None:
            parsed_ts = parsed_ts.dt.tz_convert("UTC").dt.tz_localize(None)

        df["Parsed_Timestamp"] = parsed_ts
        df = df.dropna(subset=["Parsed_Timestamp"]).copy()

        if df.empty:
            raise ValueError("No valid timestamps could be parsed from the provided data.")

        df["Window_Timestamp"] = df["Parsed_Timestamp"].dt.floor(f"{self.window_size_seconds}s")
        df = df.sort_values("Parsed_Timestamp").reset_index(drop=True)
        return df

    def aggregate_session_windows(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Aggregates individual flow records into discrete 60-second windows.
        Computes the 14 base numerical statistics. No raw IPs or ports are retained
        as individual features.
        """
        grouped = df.groupby("Window_Timestamp", observed=True)
        records: List[Dict[str, Any]] = []

        for win_ts, group in grouped:
            rec = {
                "window_timestamp": win_ts,
                "flow_count": float(len(group)),
                "total_fwd_bytes": float(group["Total Length of Fwd Packets"].sum()),
                "total_bwd_bytes": float(group["Total Length of Bwd Packets"].sum()),
                "total_fwd_packets": float(group["Total Fwd Packets"].sum()),
                "total_bwd_packets": float(group["Total Backward Packets"].sum()),
                "mean_flow_duration": float(group["Flow Duration"].mean()),
                "max_flow_duration": float(group["Flow Duration"].max()),
                "mean_packet_rate": float(group["Flow Packets/s"].mean()),
                "syn_flag_count": float(group["SYN Flag Count"].sum()),
                "rst_flag_count": float(group["RST Flag Count"].sum()),
                "psh_flag_count": float(group["PSH Flag Count"].sum()),
                "unique_dest_ports": float(group["Destination Port"].nunique()),
                "unique_src_ips": float(group["Source IP"].nunique()),
                "unique_dest_ips": float(group["Destination IP"].nunique())
            }
            records.append(rec)

        win_df = pd.DataFrame(records)
        if not win_df.empty:
            win_df = win_df.sort_values("window_timestamp").reset_index(drop=True)
        return win_df

    def build_forecasting_features(
        self, win_df: pd.DataFrame
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """
        Constructs the 29 forecasting features for each valid window W_t.
        Inference Lookahead Formulation:
        Requires 3 consecutive 60-second windows without gaps:
        - W_(t-2) at exactly t - 120s
        - W_(t-1) at exactly t - 60s
        - W_t at time t
        to forecast unobserved window W_(t+1). No future window W_(t+1) is required at inference.
        Any gap where delta_t != 60s resets history.
        """
        n_windows = len(win_df)
        samples: List[Dict[str, float]] = []
        sample_timestamps: List[str] = []
        skipped_transitions: List[Dict[str, Any]] = []

        # Count breaks between consecutive windows in the session
        gaps_detected = sum(
            1 for idx in range(1, n_windows)
            if (win_df.iloc[idx]["window_timestamp"] - win_df.iloc[idx - 1]["window_timestamp"]).total_seconds() != float(self.window_size_seconds)
        )

        for i in range(n_windows):
            curr = win_df.iloc[i]
            curr_ts = curr["window_timestamp"]

            # Must have at least 2 prior windows in session
            if i < 2:
                skipped_transitions.append({
                    "timestamp": str(curr_ts),
                    "reason": "Insufficient history: Window is before index 2 (requires W_(t-2) and W_(t-1))"
                })
                continue

            prev1 = win_df.iloc[i - 1]
            prev2 = win_df.iloc[i - 2]
            prev1_ts = prev1["window_timestamp"]
            prev2_ts = prev2["window_timestamp"]

            delta_prev1 = (curr_ts - prev1_ts).total_seconds()
            delta_prev2 = (curr_ts - prev2_ts).total_seconds()

            expected_d1 = float(self.window_size_seconds)
            expected_d2 = float(2 * self.window_size_seconds)

            if delta_prev1 != expected_d1 or delta_prev2 != expected_d2:
                skipped_transitions.append({
                    "timestamp": str(curr_ts),
                    "prev1_timestamp": str(prev1_ts),
                    "prev2_timestamp": str(prev2_ts),
                    "delta_prev1": delta_prev1,
                    "delta_prev2": delta_prev2,
                    "reason": (
                        f"Temporal discontinuity: W_(t-1) delta is {delta_prev1}s (expected {expected_d1}s), "
                        f"W_(t-2) delta is {delta_prev2}s (expected {expected_d2}s)"
                    )
                })
                continue

            # Construct exact 29-feature vector
            features: Dict[str, float] = {
                # 14 Base features from current window W_t
                "flow_count": float(curr["flow_count"]),
                "total_fwd_bytes": float(curr["total_fwd_bytes"]),
                "total_bwd_bytes": float(curr["total_bwd_bytes"]),
                "total_fwd_packets": float(curr["total_fwd_packets"]),
                "total_bwd_packets": float(curr["total_bwd_packets"]),
                "mean_flow_duration": float(curr["mean_flow_duration"]),
                "max_flow_duration": float(curr["max_flow_duration"]),
                "mean_packet_rate": float(curr["mean_packet_rate"]),
                "syn_flag_count": float(curr["syn_flag_count"]),
                "rst_flag_count": float(curr["rst_flag_count"]),
                "psh_flag_count": float(curr["psh_flag_count"]),
                "unique_dest_ports": float(curr["unique_dest_ports"]),
                "unique_src_ips": float(curr["unique_src_ips"]),
                "unique_dest_ips": float(curr["unique_dest_ips"]),

                # 8 Lag 1 features strictly from W_(t-1)
                "flow_count_lag1": float(prev1["flow_count"]),
                "total_fwd_bytes_lag1": float(prev1["total_fwd_bytes"]),
                "total_bwd_bytes_lag1": float(prev1["total_bwd_bytes"]),
                "mean_packet_rate_lag1": float(prev1["mean_packet_rate"]),
                "syn_flag_count_lag1": float(prev1["syn_flag_count"]),
                "rst_flag_count_lag1": float(prev1["rst_flag_count"]),
                "unique_dest_ports_lag1": float(prev1["unique_dest_ports"]),
                "unique_src_ips_lag1": float(prev1["unique_src_ips"]),

                # 4 Lag 2 features strictly from W_(t-2)
                "flow_count_lag2": float(prev2["flow_count"]),
                "mean_packet_rate_lag2": float(prev2["mean_packet_rate"]),
                "syn_flag_count_lag2": float(prev2["syn_flag_count"]),
                "unique_dest_ports_lag2": float(prev2["unique_dest_ports"]),

                # 3 Delta features strictly from W_t - W_(t-1)
                "flow_count_delta_1": float(curr["flow_count"] - prev1["flow_count"]),
                "packet_rate_delta_1": float(curr["mean_packet_rate"] - prev1["mean_packet_rate"]),
                "unique_ports_delta_1": float(curr["unique_dest_ports"] - prev1["unique_dest_ports"])
            }

            samples.append(features)
            sample_timestamps.append(str(curr_ts))

        if not samples:
            feature_df = pd.DataFrame(columns=self.FEATURE_NAMES, dtype=np.float64)
        else:
            feature_df = pd.DataFrame(samples)[self.FEATURE_NAMES].astype(np.float64)

        audit_info = {
            "total_windows": n_windows,
            "valid_samples_count": len(samples),
            "skipped_transitions_count": len(skipped_transitions),
            "gaps_detected": gaps_detected,
            "sample_timestamps": sample_timestamps,
            "skipped_transitions": skipped_transitions
        }

        return feature_df, audit_info

    def process_dataframe(
        self, df: pd.DataFrame, session_id: str = "session_0"
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """
        Executes end-to-end batch preprocessing and aggregation on an input DataFrame.
        Returns:
            feature_df: DataFrame with exact 29 features matching model feature manifest.
            diagnostics: Comprehensive aggregation diagnostics dictionary.
        """
        raw_rows = len(df)
        if raw_rows == 0:
            raise ValueError("Input CSV data contains 0 rows.")

        # 1. Drop completely empty rows
        df_clean = df.dropna(how="all").copy()
        if df_clean.empty:
            raise ValueError("Input CSV contains only empty rows.")

        # 2. Validate and normalize columns
        df_norm = self.validate_and_normalize_columns(df_clean)

        # 3. Clean flow metrics and median-impute Flow Packets/s
        df_metric_clean, median_pkt_rate = self.clean_flow_metrics(df_norm)

        # 4. Parse timestamps and floor to 60s windows
        df_parsed = self.parse_timestamps(df_metric_clean)
        valid_rows = len(df_parsed)

        # 5. Aggregate into discrete 60s windows
        win_df = self.aggregate_session_windows(df_parsed)
        windows_aggregated = len(win_df)

        if windows_aggregated < 3:
            raise ValueError(
                f"Insufficient temporal windows: Aggregated {windows_aggregated} window(s). "
                f"At least 3 consecutive 60-second windows (120 seconds of elapsed traffic history) "
                f"are required to construct Lag-1, Lag-2, and Delta forecasting features."
            )

        # 6. Build 29-feature forecasting matrix
        feature_df, audit_info = self.build_forecasting_features(win_df)

        if feature_df.empty:
            raise ValueError(
                f"Unable to generate valid forecasting features: {audit_info['gaps_detected']} gap(s) "
                f"detected among {windows_aggregated} windows. At least 3 consecutive 60-second "
                f"windows without gaps are required."
            )

        diagnostics = {
            "session_id": session_id,
            "raw_rows": raw_rows,
            "valid_rows": valid_rows,
            "imputed_packet_rate_median": round(median_pkt_rate, 4),
            "windows_aggregated": windows_aggregated,
            "valid_samples": len(feature_df),
            "gaps_detected": audit_info["gaps_detected"],
            "sample_timestamps": audit_info["sample_timestamps"],
            "latest_window_timestamp": audit_info["sample_timestamps"][-1] if audit_info["sample_timestamps"] else None
        }

        return feature_df, diagnostics

    def process_csv(
        self, file_path_or_buffer: Union[str, Path, io.BytesIO, io.StringIO], session_id: Optional[str] = None
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """
        Loads CSV from file path or buffer with encoding fallback and invokes process_dataframe.
        """
        sess_name = session_id
        if sess_name is None:
            if isinstance(file_path_or_buffer, (str, Path)):
                sess_name = Path(file_path_or_buffer).stem
            else:
                sess_name = "uploaded_csv"

        try:
            if isinstance(file_path_or_buffer, (str, Path)):
                df = pd.read_csv(file_path_or_buffer, encoding="utf-8", low_memory=False)
            else:
                df = pd.read_csv(file_path_or_buffer, encoding="utf-8", low_memory=False)
        except Exception:
            # Fallback to latin-1
            if isinstance(file_path_or_buffer, (str, Path)):
                df = pd.read_csv(file_path_or_buffer, encoding="latin-1", low_memory=False)
            elif hasattr(file_path_or_buffer, "seek"):
                file_path_or_buffer.seek(0)
                df = pd.read_csv(file_path_or_buffer, encoding="latin-1", low_memory=False)
            else:
                raise

        return self.process_dataframe(df, session_id=sess_name)

    def process_multiple_csv_files(
        self, file_paths: List[Union[str, Path]]
    ) -> List[Dict[str, Any]]:
        """
        Batch processes multiple CSV files independently.
        Never bridges windows or lag history across files.
        """
        results = []
        for fp in file_paths:
            path_obj = Path(fp)
            try:
                feat_df, diag = self.process_csv(path_obj, session_id=path_obj.stem)
                results.append({
                    "file_name": path_obj.name,
                    "session_id": path_obj.stem,
                    "status": "success",
                    "feature_count": len(feat_df.columns),
                    "features": feat_df,
                    "diagnostics": diag
                })
            except Exception as e:
                results.append({
                    "file_name": path_obj.name,
                    "session_id": path_obj.stem,
                    "status": "error",
                    "error_message": str(e)
                })
        return results
