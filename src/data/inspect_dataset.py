"""
Dataset Inspection Module for CICIDS2017 & Network Traffic Data.

Inspects raw and preprocessed network traffic CSVs to diagnose:
- Dimensionality (rows, columns)
- Dynamic target/label column discovery
- Attack label distribution and class imbalance
- Missing / Null values
- Duplicate rows
- Positive and Negative Infinity (+inf, -inf) occurrences
- Data types distribution and memory footprint

Supports both Pandas (vectorized high-speed) and Python standard library (streaming fallback)
so it can run in any environment with zero external dependencies if needed.
"""

import argparse
import csv
import json
import math
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple


class DatasetInspector:
    """Performs comprehensive diagnostics on network flow CSV files."""

    CANDIDATE_LABEL_NAMES = ["label", "attack", "class", "target", "attack_type"]
    ENCODINGS_TO_TRY = ["utf-8", "latin-1", "cp1252"]

    def __init__(self, file_path: str):
        self.file_path = Path(file_path)
        if not self.file_path.exists():
            raise FileNotFoundError(f"Dataset file not found at: {self.file_path.resolve()}")

    def identify_label_column(self, columns: List[str]) -> Optional[str]:
        """
        Dynamically identify the target/label column by inspecting column names
        without hardcoding assumptions.
        """
        # 1. Exact match (case-insensitive stripped)
        for col in columns:
            cleaned = col.strip().lower()
            if cleaned in self.CANDIDATE_LABEL_NAMES:
                return col

        # 2. Substring match if exact match not found
        for col in columns:
            cleaned = col.strip().lower()
            if any(candidate in cleaned for candidate in self.CANDIDATE_LABEL_NAMES):
                return col

        return None

    def _inspect_streaming(self, nrows: Optional[int] = None) -> Dict[str, Any]:
        """
        Streaming inspection using standard library (csv module).
        Memory efficient (O(1) RAM) and runs without third-party dependencies.
        """
        last_error = None
        for enc in self.ENCODINGS_TO_TRY:
            try:
                with open(self.file_path, mode="r", encoding=enc, errors="replace") as f:
                    reader = csv.reader(f)
                    try:
                        raw_columns = next(reader)
                    except StopIteration:
                        return self._empty_report(raw_columns=[])

                    cols_with_whitespace = [c for c in raw_columns if c != c.strip()]
                    label_col = self.identify_label_column(raw_columns)
                    label_idx = raw_columns.index(label_col) if label_col else -1

                    total_rows = 0
                    duplicate_count = 0
                    seen_rows = set()
                    label_counts = Counter()
                    cols_with_nulls = Counter()
                    cols_with_pos_inf = Counter()
                    cols_with_neg_inf = Counter()

                    # Type tracking for each column
                    type_detectors = [
                        {"int": 0, "float": 0, "str": 0} for _ in raw_columns
                    ]

                    for row in reader:
                        total_rows += 1

                        # Duplicate check (using hash of tuple)
                        row_tuple = tuple(row)
                        if row_tuple in seen_rows:
                            duplicate_count += 1
                        else:
                            # Keep hash set bounded if large
                            if len(seen_rows) < 100_000:
                                seen_rows.add(row_tuple)

                        # Process cells
                        for i, cell in enumerate(row):
                            if i >= len(raw_columns):
                                continue

                            val_str = cell.strip()

                            # Missing check
                            if val_str == "" or val_str.lower() in ("nan", "null", "none"):
                                cols_with_nulls[raw_columns[i]] += 1
                                continue

                            # Infinity check
                            lower_val = val_str.lower()
                            if lower_val in ("infinity", "+infinity", "inf", "+inf"):
                                cols_with_pos_inf[raw_columns[i]] += 1
                                type_detectors[i]["float"] += 1
                                continue
                            elif lower_val in ("-infinity", "-inf"):
                                cols_with_neg_inf[raw_columns[i]] += 1
                                type_detectors[i]["float"] += 1
                                continue

                            # Try numeric parse
                            try:
                                parsed_int = int(val_str)
                                type_detectors[i]["int"] += 1
                                continue
                            except ValueError:
                                pass

                            try:
                                parsed_float = float(val_str)
                                if math.isinf(parsed_float):
                                    if parsed_float > 0:
                                        cols_with_pos_inf[raw_columns[i]] += 1
                                    else:
                                        cols_with_neg_inf[raw_columns[i]] += 1
                                type_detectors[i]["float"] += 1
                                continue
                            except ValueError:
                                type_detectors[i]["str"] += 1

                        # Label distribution
                        if label_idx != -1 and label_idx < len(row):
                            lbl_val = row[label_idx].strip()
                            label_counts[lbl_val] += 1

                        if nrows and total_rows >= nrows:
                            break

                    # Summarize label distribution
                    label_dist = {}
                    if label_col and total_rows > 0:
                        for k, v in label_counts.most_common():
                            label_dist[k] = {
                                "count": v,
                                "percentage": round((v / total_rows) * 100, 4)
                            }

                    # Summarize inferred types
                    dtypes_summary = Counter()
                    for detector in type_detectors:
                        if detector["str"] > 0:
                            dtypes_summary["object/str"] += 1
                        elif detector["float"] > 0:
                            dtypes_summary["float64"] += 1
                        elif detector["int"] > 0:
                            dtypes_summary["int64"] += 1
                        else:
                            dtypes_summary["empty/null"] += 1

                    file_size_mb = round(os.path.getsize(self.file_path) / (1024 * 1024), 2)

                    return {
                        "file_name": self.file_path.name,
                        "file_size_mb": file_size_mb,
                        "rows_inspected": total_rows,
                        "columns_count": len(raw_columns),
                        "memory_usage_mb": "< 5 (Streaming O(1) RAM)",
                        "target_column": label_col,
                        "columns_with_whitespace": cols_with_whitespace,
                        "columns_list": raw_columns,
                        "dtypes_summary": dict(dtypes_summary),
                        "duplicate_rows": duplicate_count,
                        "total_null_cells": sum(cols_with_nulls.values()),
                        "columns_with_nulls": dict(cols_with_nulls),
                        "total_positive_infinities": sum(cols_with_pos_inf.values()),
                        "columns_with_pos_inf": dict(cols_with_pos_inf),
                        "total_negative_infinities": sum(cols_with_neg_inf.values()),
                        "columns_with_neg_inf": dict(cols_with_neg_inf),
                        "label_distribution": label_dist
                    }
            except Exception as e:
                last_error = e
                continue

        raise RuntimeError(f"Failed to inspect {self.file_path.name}: {last_error}")

    def inspect(self, nrows: Optional[int] = None) -> Dict[str, Any]:
        """
        Run full diagnostic inspection on the dataset.
        Uses Pandas if available for speed, falling back to streaming standard library.
        """
        try:
            import pandas as pd
            import numpy as np

            # Pandas accelerated reader
            last_error = None
            for enc in self.ENCODINGS_TO_TRY:
                try:
                    df = pd.read_csv(self.file_path, nrows=nrows, encoding=enc, low_memory=False)
                    return self._inspect_pandas(df)
                except UnicodeDecodeError as e:
                    last_error = e
                    continue
                except Exception as e:
                    raise RuntimeError(f"Pandas read error on {self.file_path.name}: {e}")

            if last_error:
                raise last_error

        except ImportError:
            # Fallback to standard library streaming
            return self._inspect_streaming(nrows=nrows)

    def _inspect_pandas(self, df: Any) -> Dict[str, Any]:
        """Inspection logic when Pandas & NumPy are installed."""
        import numpy as np
        import pandas as pd

        total_rows, total_cols = df.shape
        raw_columns = list(df.columns)
        cols_with_whitespace = [c for c in raw_columns if c != c.strip()]
        label_col = self.identify_label_column(raw_columns)

        # Label distribution
        label_dist = {}
        if label_col:
            val_counts = df[label_col].value_counts(dropna=False)
            total = len(df)
            for k, v in val_counts.items():
                label_name = str(k).strip() if pd.notna(k) else "NaN/Missing"
                percentage = (v / total) * 100
                label_dist[label_name] = {
                    "count": int(v),
                    "percentage": round(percentage, 4)
                }

        # Nulls
        null_counts = df.isna().sum()
        cols_with_nulls = {col: int(cnt) for col, cnt in null_counts.items() if cnt > 0}

        # Duplicates
        try:
            duplicate_rows_count = int(df.duplicated().sum())
        except Exception:
            duplicate_rows_count = -1

        # Infinities
        pos_inf_counts = {}
        neg_inf_counts = {}
        total_pos_inf = 0
        total_neg_inf = 0

        numeric_cols = df.select_dtypes(include=[np.number]).columns
        for col in numeric_cols:
            col_series = df[col]
            p_inf = int(np.isposinf(col_series).sum())
            n_inf = int(np.isneginf(col_series).sum())
            if p_inf > 0:
                pos_inf_counts[col] = p_inf
                total_pos_inf += p_inf
            if n_inf > 0:
                neg_inf_counts[col] = n_inf
                total_neg_inf += n_inf

        non_numeric_cols = [c for c in df.columns if c not in numeric_cols]
        for col in non_numeric_cols:
            str_series = df[col].astype(str).str.strip().str.lower()
            p_inf_str = int((str_series.isin(["infinity", "+infinity", "inf", "+inf"])).sum())
            n_inf_str = int((str_series.isin(["-infinity", "-inf"])).sum())
            if p_inf_str > 0:
                pos_inf_counts[col] = pos_inf_counts.get(col, 0) + p_inf_str
                total_pos_inf += p_inf_str
            if n_inf_str > 0:
                neg_inf_counts[col] = neg_inf_counts.get(col, 0) + n_inf_str
                total_neg_inf += n_inf_str

        dtypes_summary = {str(k): int(v) for k, v in df.dtypes.value_counts().items()}
        memory_usage_mb = round(df.memory_usage(deep=True).sum() / (1024 * 1024), 2)
        file_size_mb = round(os.path.getsize(self.file_path) / (1024 * 1024), 2)

        return {
            "file_name": self.file_path.name,
            "file_size_mb": file_size_mb,
            "rows_inspected": total_rows,
            "columns_count": total_cols,
            "memory_usage_mb": f"{memory_usage_mb} MB",
            "target_column": label_col,
            "columns_with_whitespace": cols_with_whitespace,
            "columns_list": raw_columns,
            "dtypes_summary": dtypes_summary,
            "duplicate_rows": duplicate_rows_count,
            "total_null_cells": int(null_counts.sum()),
            "columns_with_nulls": cols_with_nulls,
            "total_positive_infinities": total_pos_inf,
            "columns_with_pos_inf": pos_inf_counts,
            "total_negative_infinities": total_neg_inf,
            "columns_with_neg_inf": neg_inf_counts,
            "label_distribution": label_dist
        }

    def _empty_report(self, raw_columns: List[str]) -> Dict[str, Any]:
        return {
            "file_name": self.file_path.name,
            "file_size_mb": 0.0,
            "rows_inspected": 0,
            "columns_count": len(raw_columns),
            "memory_usage_mb": "0 MB",
            "target_column": None,
            "columns_with_whitespace": [],
            "columns_list": raw_columns,
            "dtypes_summary": {},
            "duplicate_rows": 0,
            "total_null_cells": 0,
            "columns_with_nulls": {},
            "total_positive_infinities": 0,
            "columns_with_pos_inf": {},
            "total_negative_infinities": 0,
            "columns_with_neg_inf": {},
            "label_distribution": {}
        }


def print_inspection_report(report: Dict[str, Any]):
    """Pretty prints the diagnostic report to terminal output."""
    sep = "=" * 75
    sub_sep = "-" * 75

    print(sep)
    print("      CICIDS2017 & NETWORK TRAFFIC DATASET INSPECTION REPORT")
    print(sep)
    print(f"File Name:              {report['file_name']}")
    print(f"File Size on Disk:      {report['file_size_mb']} MB")
    print(f"Rows Inspected:         {report['rows_inspected']:,}")
    print(f"Columns Count:          {report['columns_count']}")
    print(f"Memory Usage in RAM:    {report['memory_usage_mb']}")
    print(f"Detected Label Column:  {report['target_column'] or 'NOT FOUND (Check column names)'}")
    print(sub_sep)

    print("Data Types Breakdown:")
    for dtype_str, count in report["dtypes_summary"].items():
        print(f"  - {dtype_str}: {count} columns")

    print(sub_sep)
    print("Data Quality Diagnostics:")
    print(f"  - Duplicate Rows:             {report['duplicate_rows']:,}")
    print(f"  - Total Missing (NaN/Null):   {report['total_null_cells']:,}")
    if report["columns_with_nulls"]:
        print("    Columns containing missing values:")
        for col, count in report["columns_with_nulls"].items():
            print(f"      * {repr(col)}: {count:,} nulls")
    else:
        print("    No missing values detected.")

    print(f"  - Positive Infinities (+inf): {report['total_positive_infinities']:,}")
    if report["columns_with_pos_inf"]:
        for col, count in report["columns_with_pos_inf"].items():
            print(f"      * {repr(col)}: {count:,} occurrences")

    print(f"  - Negative Infinities (-inf): {report['total_negative_infinities']:,}")
    if report["columns_with_neg_inf"]:
        for col, count in report["columns_with_neg_inf"].items():
            print(f"      * {repr(col)}: {count:,} occurrences")

    if report["columns_with_whitespace"]:
        print(f"  - Columns with Whitespace:    {len(report['columns_with_whitespace'])} columns")
        print(f"    Examples: {report['columns_with_whitespace'][:5]}")

    print(sub_sep)
    print("Target Label Distribution:")
    if report["label_distribution"]:
        for label, stats in report["label_distribution"].items():
            print(f"  - {label:<35} {stats['count']:>10,} rows ({stats['percentage']:>6.2f}%)")
    else:
        print("  No label column identified to compute class distribution.")

    print(sep)


def main():
    parser = argparse.ArgumentParser(
        description="Inspect and diagnose CICIDS2017 network traffic CSV files."
    )
    parser.add_argument(
        "--file", "-f",
        required=True,
        help="Path to the network traffic CSV file to inspect."
    )
    parser.add_argument(
        "--sample", "-s",
        type=int,
        default=None,
        help="Optional row limit to read (useful for quick inspection of large files)."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format instead of formatted text."
    )

    args = parser.parse_args()

    try:
        inspector = DatasetInspector(args.file)
        report = inspector.inspect(nrows=args.sample)

        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_inspection_report(report)

    except Exception as e:
        print(f"Error during inspection: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
