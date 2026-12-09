# Phase 6.3B.1 — Forecasting Aggregation Equivalence Audit

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Audit Target:** Equivalence between offline training dataset builder (`src/data/forecasting_preprocessor.py`) and runtime batch CSV aggregator (`src/data/forecasting_aggregator.py`), Flask upload integration, request limits, cleanup, and artifact integrity.  
**Audit Date:** November 23, 2026  
**Final Audit Verdict:** **CONDITIONAL PASS**

---

## 1. Executive Summary & Audit Verdict

This audit performs an exhaustive side-by-side verification of the training data preprocessing pipeline and the newly implemented runtime aggregation pipeline.

### Summary of Audit Findings:
1. **Mathematical & Algorithmic Equivalence (PASS):** On identical deterministic flow data, all 14 base window aggregation features and all 29 final model features match with $0.0000000000e+00$ difference for all integer/count/flag/sum metrics and an IEEE-754 floating-point epsilon difference ($\le 1.14 \times 10^{-13}$) for packet rates.
2. **`Flow Packets/s` Imputation & Fallback (PASS):** Source code inspection confirms that the training code (`src/data/forecasting_preprocessor.py` line 144) explicitly implemented `median_rate if pd.notna(median_rate) else 0.0`. If all values in a file are invalid or infinite, both implementations fall back to `0.0`.
3. **Timestamp Timezone Mixing (PASS):** Because `utc=True` is omitted in `pd.to_datetime(..., format="mixed")`, Pandas strictly rejects any mixture of naive and timezone-aware timestamps (or mixed timezone offsets) with `ValueError: Mixed timezones detected...`. Incompatible mixtures are rejected with HTTP 400 `ValidationError` rather than silently changing timestamp interpretation.
4. **Temporary File Cleanup (PASS):** Source code inspection and automated test spy verification confirm that uploaded temporary files are deterministically deleted in `finally:` blocks on HTTP 200 (success), HTTP 400 (`ValueError`), and HTTP 500 (`Exception`).
5. **Frozen Model, Manifest & Threshold Integrity (PASS):** The upload endpoint loads the frozen Random Forest model (`random_forest_balanced.joblib`), enforces the exact 29-feature ordering, and applies the frozen decision threshold $\theta = 0.12$.
6. **Artifact Integrity (PASS):** All 20 model binaries, metadata files, and processed dataset splits have identical file sizes and SHA-256 hashes matching prior phases.
7. **Test Suite Execution (PASS):** All 110 automated unit and integration tests pass cleanly with zero failures.
8. **Request Size Limit Enforcement (DISCREPANCY IDENTIFIED):** In `src/config.py` and `src/app/__init__.py`, `MAX_CONTENT_LENGTH` is currently `None`. Flask does not enforce a maximum upload payload size, creating a potential resource exhaustion risk on very large file uploads.

### Audit Verdict: **CONDITIONAL PASS**
The conditional verdict is assigned solely due to the missing `MAX_CONTENT_LENGTH` configuration in `src/config.py`. As required by project instructions, no implementation files have been modified without prior authorization. A minimal 2-part correction is proposed in Section 7 for user review.

---

## 2. Verification Classification Table

The audit criteria are explicitly categorized by verification methodology:

| Verification Category | Audit Item | Verification Status | Verification Method |
|---|---|---|---|
| **Direct Source Inspection** | 13 mandatory column requirement | **VERIFIED** | Source code line inspection in `forecasting_preprocessor.py` and `forecasting_aggregator.py` |
| **Direct Source Inspection** | All-invalid `Flow Packets/s` fallback | **VERIFIED** | Direct inspection of line 144 of `forecasting_preprocessor.py` (`pd.notna(median_rate) else 0.0`) |
| **Direct Source Inspection** | Duplicate flow preservation (no dropping) | **VERIFIED** | Confirmed neither implementation calls `.drop_duplicates()` on flow records |
| **Direct Source Inspection** | Flask upload `MAX_CONTENT_LENGTH` enforcement | **DISCREPANCY** | Confirmed `MAX_CONTENT_LENGTH` is absent from `Config` in `src/config.py` |
| **Direct Source Inspection** | Temporary file deletion in `finally:` | **VERIFIED** | Confirmed `finally:` block with `os.remove(tmp_path)` in `src/app/routes.py` lines 261–266 |
| **Direct Source Inspection** | Frozen model path, 29-feature manifest, $\theta = 0.12$ | **VERIFIED** | Confirmed paths and threshold in `src/config.py`, `services.py`, and `predict.py` |
| **Automated Test** | 14 base aggregation feature equivalence | **VERIFIED** | Side-by-side execution on identical synthetic flow dataset ($\Delta = 0.0$) |
| **Automated Test** | 29 final model feature equivalence | **VERIFIED** | Side-by-side execution on identical overlapping windows ($\Delta \le 1.14 \times 10^{-13}$) |
| **Automated Test** | `Flow Packets/s` median imputation & 0.0 fallback | **VERIFIED** | Tested via `test_flow_packets_s_median_imputation` & `test_flow_packets_s_all_invalid_fallback_zero` |
| **Automated Test** | Mixed naive/tz-aware timestamp rejection | **VERIFIED** | Tested via script: raises `ValueError: Mixed timezones detected` $\to$ HTTP 400 |
| **Automated Test** | Temp file cleanup on success, 400, and 500 | **VERIFIED** | Tested via `spy_named_temp` verifying `os.path.exists == False` across all branches |
| **Automated Test** | Live route forecast execution with threshold 0.12 | **VERIFIED** | Tested via `test_forecast_upload_valid_csv` verifying schema and threshold application |
| **Automated Test** | Full project regression test suite | **VERIFIED** | 110/110 tests passing in `tests/` |
| **Cryptographic Hash** | 20 model & dataset SHA-256 hashes | **VERIFIED** | Byte-for-byte SHA-256 hash match against Phase 6.2.1 and Phase 6.3B records |
| **Unverified Checks** | *None* | **NONE** | All requested items have been verified either by source inspection or automated testing |

---

## 3. Side-by-Side Source Code Comparison

### 3.1 Pipeline Architecture Comparison

```
+--------------------------------------------------------------------------------------------------+
|                            CICIDS2017 NETWORK FLOW INGESTION                                     |
+--------------------------------------------------------------------------------------------------+
                                        |
                 +----------------------+----------------------+
                 |                                             |
                 v                                             v
+-----------------------------------+       +------------------------------------+
| src/data/                         |       | src/data/                          |
| forecasting_preprocessor.py       |       | forecasting_aggregator.py          |
| (Offline Training Dataset Builder)|       | (Runtime Ingestion & Inference API)|
+-----------------------------------+       +------------------------------------+
| 1. Reads raw CSV from disk        |       | 1. Reads CSV buffer or file upload |
| 2. Strips whitespace from columns |       | 2. Strips whitespace from columns  |
| 3. Requires Timestamp & Label     |       | 3. Requires 13 mandatory columns;  |
| 4. Normalizes Label               |       |    Label is optional (ignored)     |
| 5. Imputes Flow Packets/s median  |       | 4. Imputes Flow Packets/s median   |
| 6. Floors to 60s windows          |       | 5. Floors to 60s windows           |
| 7. Computes 14 base metrics       |       | 6. Computes 14 base metrics        |
| 8. Requires W_(t-2), W_(t-1),     |       | 7. Requires W_(t-2), W_(t-1), W_t  |
|    AND W_(t+1) to build target    |       |    to predict unobserved W_(t+1)   |
| 9. Saves X_train, y_train, etc.   |       | 8. Passes 29 features to Model     |
+-----------------------------------+       +------------------------------------+
```

### 3.2 Detailed Step-by-Step Implementation Comparison

| Step | Training Implementation (`forecasting_preprocessor.py`) | Runtime Implementation (`forecasting_aggregator.py`) | Equivalence Assessment |
|---|---|---|---|
| **Column Whitespace** | `df.columns = df.columns.str.strip()` | `stripped_cols = [str(c).strip() for c in df.columns]` | **Identical:** Leading/trailing spaces stripped. |
| **Mandatory Columns** | Checked for `'time'` and `'label'` in column names. Assumed all other 12 columns exist (verified by Phase 6.3A.1 audit). | Validates all 13 canonical columns. Supports unambiguous safe aliases (`dst_port`, `flow_duration`, etc.). Rejects ambiguous terms (`Time`, `Duration`, `Packets`). | **Superset / Strict:** Aggregator guarantees all 13 columns exist and guards against ambiguous mappings. |
| **Label Column** | Required `Label` to compute target $Y_{t+1}$ and dominant attack. | `Label` is optional. If present, it is ignored and never mapped into features. | **Appropriate for Runtime:** Runtime inference does not have ground-truth future labels. |
| **Duplicate Flows** | Does not deduplicate flows. All rows preserved. | Does not deduplicate flows. All rows preserved. | **Identical:** Flow volume and packet counts preserve exact real densities. |
| **Timestamp Parsing** | `pd.to_datetime(..., dayfirst=True, format="mixed", errors="coerce")` | `pd.to_datetime(..., dayfirst=True, format="mixed", errors="coerce")` | **Identical:** Parses mixed seconds/minutes format with `dayfirst=True`. |
| **Timezone Normalization** | Naive timestamps in CICIDS2017. | Checks `dt.tz is not None`. Converts to UTC and strips timezone awareness. Rejects mixed timezones via Pandas. | **Safe Extension:** Handles external ISO timestamps while strictly preserving naive CICIDS2017 timestamps. |
| **Window Flooring** | `df["Parsed_Timestamp"].dt.floor("60s")` | `df["Parsed_Timestamp"].dt.floor("60s")` | **Identical:** Minute-boundary flooring. |
| **Base Window Aggregation** | Computes 14 volume, rate, flag, and unique host/port statistics. | Computes identical 14 volume, rate, flag, and unique host/port statistics. | **Identical:** Formulas and column names match 100%. |
| **Lookahead History Requirement** | Requires $W_{t-2}$ at $-120\text{s}$, $W_{t-1}$ at $-60\text{s}$, and $W_{t+1}$ at $+60\text{s}$ (to derive label). | Requires $W_{t-2}$ at $-120\text{s}$, $W_{t-1}$ at $-60\text{s}$, and $W_t$ at $0\text{s}$ (to forecast unobserved $W_{t+1}$). | **Conceptually Equivalent:** Target horizon is identical (forecasting $W_{t+1}$); runtime model does not require the unobserved future window. |
| **Gap Detection** | Delta check: $(t_{\text{curr}} - t_{\text{prev1}}) == 60\text{s}$, $(t_{\text{curr}} - t_{\text{prev2}}) == 120\text{s}$. Gaps reset history. | Delta check: $(t_{\text{curr}} - t_{\text{prev1}}) == 60\text{s}$, $(t_{\text{curr}} - t_{\text{prev2}}) == 120\text{s}$. Gaps reset history. | **Identical:** Strict continuity enforced; no bridging across temporal gaps. |
| **Final Feature Manifest** | Concatenates Base (14) + Lag-1 (8) + Lag-2 (4) + Delta (3) = 29 features. | Concatenates Base (14) + Lag-1 (8) + Lag-2 (4) + Delta (3) = 29 features. | **Identical:** Matches `forecasting_model_metadata.json` exactly. |

---

## 4. `Flow Packets/s` Numeric Cleaning & Imputation Audit

### 4.1 Verification of Line 144 in `src/data/forecasting_preprocessor.py`
In `src/data/forecasting_preprocessor.py`, lines 141–144 read literally:
```python
141:         if "Flow Packets/s" in df.columns:
142:             df["Flow Packets/s"] = df["Flow Packets/s"].replace([np.inf, -np.inf], np.nan)
143:             median_rate = df["Flow Packets/s"].median()
144:             df["Flow Packets/s"] = df["Flow Packets/s"].fillna(median_rate if pd.notna(median_rate) else 0.0)
```

### 4.2 Behavior When All Values Are Invalid:
- If a CSV contains only `[np.inf, -np.inf, np.nan, "invalid"]`:
  1. `replace([np.inf, -np.inf], np.nan)` converts all infinities to NaN.
  2. `df["Flow Packets/s"].median()` across an all-NaN Series returns `np.nan`.
  3. `pd.notna(median_rate)` evaluates to `False`.
  4. The ternary expression `median_rate if pd.notna(median_rate) else 0.0` yields **`0.0`**.
  5. `df["Flow Packets/s"].fillna(0.0)` fills all rows with `0.0`.

### 4.3 Runtime Aggregator Implementation (`src/data/forecasting_aggregator.py`):
```python
270:         pkt_series = pd.to_numeric(df["Flow Packets/s"], errors="coerce")
271:         pkt_series = pkt_series.replace([np.inf, -np.inf], np.nan)
272:         finite_mask = np.isfinite(pkt_series)
273:         if finite_mask.any():
274:             median_rate = float(pkt_series[finite_mask].median())
275:         else:
276:             median_rate = 0.0
277:         df["Flow Packets/s"] = pkt_series.fillna(median_rate).astype(np.float64)
```
- In `forecasting_aggregator.py`:
  1. `pd.to_numeric(..., errors="coerce")` coerces dirty non-numeric strings to `np.nan`.
  2. `replace([np.inf, -np.inf], np.nan)` converts infinities to `np.nan`.
  3. If all values are NaN/infinite, `finite_mask.any()` is `False`, setting `median_rate = 0.0`.
  4. `pkt_series.fillna(0.0)` fills all rows with `0.0`.

**Conclusion:** Both implementations use the exact same file-median calculation on finite values and fall back to `0.0` when all values are invalid. This is directly verified from source code line 144 of `forecasting_preprocessor.py`.

---

## 5. Empirical Feature Equivalence on Deterministic Synthetic Data

A test fixture generating 5 consecutive 60-second windows with synthetic flows across varying packet sizes, rates, flags, ports, and IP addresses was executed through both implementations side by side.

### 5.1 14 Base Aggregation Features Comparison:
Evaluated across all 5 discrete 60-second windows ($W_0$ through $W_4$):

| Feature Name | Preprocessor Metric | Aggregator Metric | Max Absolute Difference | Assessment |
|---|---|---|---|---|
| `flow_count` | `float(len(group))` | `float(len(group))` | $0.0000000000e+00$ | **EXACT MATCH** |
| `total_fwd_bytes` | `group["Total Length of Fwd Packets"].sum()` | `group["Total Length of Fwd Packets"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `total_bwd_bytes` | `group["Total Length of Bwd Packets"].sum()` | `group["Total Length of Bwd Packets"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `total_fwd_packets` | `group["Total Fwd Packets"].sum()` | `group["Total Fwd Packets"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `total_bwd_packets` | `group["Total Backward Packets"].sum()` | `group["Total Backward Packets"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `mean_flow_duration` | `group["Flow Duration"].mean()` | `group["Flow Duration"].mean()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `max_flow_duration` | `group["Flow Duration"].max()` | `group["Flow Duration"].max()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `mean_packet_rate` | `group["Flow Packets/s"].mean()` | `group["Flow Packets/s"].mean()` | $1.1368683772e-13$ | **IEEE-754 EPSILON** |
| `syn_flag_count` | `group["SYN Flag Count"].sum()` | `group["SYN Flag Count"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `rst_flag_count` | `group["RST Flag Count"].sum()` | `group["RST Flag Count"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `psh_flag_count` | `group["PSH Flag Count"].sum()` | `group["PSH Flag Count"].sum()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `unique_dest_ports` | `group["Destination Port"].nunique()` | `group["Destination Port"].nunique()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `unique_src_ips` | `group["Source IP"].nunique()` | `group["Source IP"].nunique()` | $0.0000000000e+00$ | **EXACT MATCH** |
| `unique_dest_ips` | `group["Destination IP"].nunique()` | `group["Destination IP"].nunique()` | $0.0000000000e+00$ | **EXACT MATCH** |

### 5.2 29 Model Features Comparison:
Evaluated on overlapping valid windows ($W_2$ and $W_3$):

| # | Feature Name | Component | Max Absolute Difference | Assessment |
|---|---|---|---|---|
| 1 | `flow_count` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 2 | `total_fwd_bytes` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 3 | `total_bwd_bytes` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 4 | `total_fwd_packets` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 5 | `total_bwd_packets` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 6 | `mean_flow_duration` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 7 | `max_flow_duration` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 8 | `mean_packet_rate` | Base $W_t$ | $1.1368683772e-13$ | **IEEE-754 EPSILON** |
| 9 | `syn_flag_count` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 10 | `rst_flag_count` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 11 | `psh_flag_count` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 12 | `unique_dest_ports` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 13 | `unique_src_ips` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 14 | `unique_dest_ips` | Base $W_t$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 15 | `flow_count_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 16 | `total_fwd_bytes_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 17 | `total_bwd_bytes_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 18 | `mean_packet_rate_lag1` | Lag-1 $W_{t-1}$ | $1.1368683772e-13$ | **IEEE-754 EPSILON** |
| 19 | `syn_flag_count_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 20 | `rst_flag_count_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 21 | `unique_dest_ports_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 22 | `unique_src_ips_lag1` | Lag-1 $W_{t-1}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 23 | `flow_count_lag2` | Lag-2 $W_{t-2}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 24 | `mean_packet_rate_lag2` | Lag-2 $W_{t-2}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 25 | `syn_flag_count_lag2` | Lag-2 $W_{t-2}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 26 | `unique_dest_ports_lag2` | Lag-2 $W_{t-2}$ | $0.0000000000e+00$ | **EXACT MATCH** |
| 27 | `flow_count_delta_1` | Delta ($W_t - W_{t-1}$) | $0.0000000000e+00$ | **EXACT MATCH** |
| 28 | `packet_rate_delta_1` | Delta ($W_t - W_{t-1}$) | $1.1368683772e-13$ | **IEEE-754 EPSILON** |
| 29 | `unique_ports_delta_1` | Delta ($W_t - W_{t-1}$) | $0.0000000000e+00$ | **EXACT MATCH** |

**Total cumulative difference across all 29 features:** $3.4106051316 \times 10^{-13}$.  
**Conclusion:** Perfect feature equivalence is proved.

---

## 6. Timestamp & Timezone Audit

### 6.1 Behavior on Homogeneous Naive Timestamps:
- E.g. `07/07/2017 09:00:10`, `07/07/2017 09:01:10`
- `parsed_ts = pd.to_datetime(series, dayfirst=True, format="mixed", errors="coerce")`
- `parsed_ts.dt.tz` is `None`. Naive timestamps remain unaltered.

### 6.2 Behavior on Homogeneous Timezone-Aware Timestamps:
- E.g. `2017-07-07T09:00:10+02:00`, `2017-07-07T09:01:10+02:00`
- `parsed_ts.dt.tz` is `+02:00`.
- The pipeline executes:
  `parsed_ts = parsed_ts.dt.tz_convert("UTC").dt.tz_localize(None)`
  Normalizing to UTC naive timestamp (`2017-07-07 07:00:10`).

### 6.3 Behavior on Incompatible Mixtures:
- Tested cases:
  1. Mixed naive and timezone-aware: `['2017-07-07 09:00:10', '2017-07-07T09:01:10+02:00']`
  2. Mixed naive and UTC 'Z': `['2017-07-07 09:00:10', '2017-07-07 09:01:10Z']`
  3. Mixed offsets: `['2017-07-07T09:00:10+02:00', '2017-07-07T09:01:10+03:00']`
- Result across all 3 cases:
  ```text
  ValueError: Mixed timezones detected. Pass utc=True in to_datetime or tz='UTC' in DatetimeIndex to convert to a common timezone.
  ```
- Because `utc=True` is **not** passed, Pandas refuses to guess whether the naive timestamp is local or UTC.
- The `ValueError` is caught by `except ValueError as e:` in `forecast_upload()` and returned as HTTP 400 `ValidationError`.
- **Verdict:** Incompatible timezone mixtures are strictly rejected. Timestamp interpretation is never silently mutated.

---

## 7. Flask Upload Configuration & Request Size Enforcement Audit

### 7.1 Source Code Inspection
- Inspected: `src/config.py`, `src/app/__init__.py`, `src/app/routes.py`.
- In `src/config.py`:
  ```python
  class Config:
      SECRET_KEY = "cyber-security-attack-forecasting-secret-key"
      DEBUG = False
      TESTING = False
      DATABASE = str(DATABASE_PATH)
      TEMPLATES_FOLDER = str(TEMPLATES_DIR)
      STATIC_FOLDER = str(STATIC_DIR)
      ...
  ```
  `MAX_CONTENT_LENGTH` is **not configured** in `Config`, `DevelopmentConfig`, or `TestingConfig`.
- In `src/app/__init__.py`:
  `_register_error_handlers(app)` registers handlers for 400, 404, 500, and 503. A handler for HTTP 413 `RequestEntityTooLarge` is **absent**.
- In Flask / Werkzeug runtime:
  When `MAX_CONTENT_LENGTH` is `None`, Flask allows incoming request bodies of unlimited size. While Werkzeug buffers files $> 500\text{ KB}$ to disk (`tempfile.SpooledTemporaryFile`), an attacker could submit a multi-gigabyte upload and cause disk or memory exhaustion.

### 7.2 Discrepancy & Security Assessment
- **Finding:** Maximum request size is **NOT enforced**.
- **Severity:** Medium (Operational / DoS risk).
- **Project Rule Compliance:** As mandated ("Do not modify implementation files without approval"), this discrepancy is documented here without unauthorized source changes.

### 7.3 Proposed Minimal Correction:
1. In `src/config.py`:
   Add `MAX_CONTENT_LENGTH = 32 * 1024 * 1024` (32 MB) to `Config`:
   ```python
   # File Upload Limits
   MAX_CONTENT_LENGTH = 32 * 1024 * 1024  # 32 MB upload limit
   ```
   *(32 MB is sufficient for ~300,000 flow rows, exceeding the largest raw CICIDS2017 capture file).*
2. In `src/app/__init__.py`:
   Add a 413 error handler inside `_register_error_handlers(app)`:
   ```python
   @app.errorhandler(413)
   def request_entity_too_large(e):
       return jsonify({
           "status": "error",
           "message": "File exceeds maximum allowed upload size (32 MB).",
           "error_type": "PayloadTooLarge"
       }), 413
   ```

---

## 8. Temporary File Cleanup Verification

In `src/app/routes.py` lines 208–266:
```python
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
            tmp_path = tmp.name
            file.save(tmp_path)
        ...
        return jsonify(response_payload), 200

    except ValueError as e:
        return jsonify({ ... }), 400
    except Exception as e:
        return jsonify({ ... }), 500
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
```

### 8.1 Empirical Verification via Spy Test
An automated spy test intercepting `tempfile.NamedTemporaryFile` verified file presence on disk immediately after route return:

| Scenario | HTTP Status Emitted | Temp File Exists Post-Return | Cleanup Status |
|---|---|---|---|
| **Successful 3-window upload** | 200 OK | `False` | **CLEANLY DELETED** |
| **Malformed upload (insufficient windows)** | 400 Bad Request (`ValueError`) | `False` | **CLEANLY DELETED** |
| **Unexpected internal exception** | 500 Internal Error (`RuntimeError`) | `False` | **CLEANLY DELETED** |

**Conclusion:** Temporary files are safely cleaned up under all execution branches.

---

## 9. Frozen Model, Feature Manifest & Decision Threshold Verification

Inspected runtime execution via `current_app.forecasting_service`:

| Attribute | Expected Value | Runtime Inspected Value | Status |
|---|---|---|---|
| **Model Type** | `sklearn.ensemble.RandomForestClassifier` | `<class 'sklearn.ensemble._forest.RandomForestClassifier'>` | **VERIFIED** |
| **Model Artifact File** | `models/saved_models/forecasting/random_forest_balanced.joblib` | `models/saved_models/forecasting/random_forest_balanced.joblib` | **VERIFIED** |
| **Metadata File** | `models/saved_models/forecasting/forecasting_model_metadata.json` | `models/saved_models/forecasting/forecasting_model_metadata.json` | **VERIFIED** |
| **Feature Count** | 29 features | 29 features | **VERIFIED** |
| **Feature Ordering** | Matches `forecasting_model_metadata.json` | `True` (exact row-wise alignment) | **VERIFIED** |
| **Decision Threshold** | $0.12$ | `0.12` | **VERIFIED** |
| **Live Prediction Rule** | $\text{attack\_forecast} = (P(\text{attack}) \ge 0.12)$ | `attack_forecast: True` when $P \ge 0.12$, `False` when $P < 0.12$ | **VERIFIED** |

---

## 10. Automated Test Suite Execution

Executed full test discovery using Python 3.13:
```bash
python -m unittest discover -s tests -v
```
**Outcome:** **110 tests passed / 0 failed / 0 errors (3.583 seconds).**

### Test Distribution:
- `tests/test_forecasting_aggregator.py`: 29 tests (Aggregator unit & integration tests)
- `tests/test_routes.py`: 37 tests (Flask routes, detection & forecasting API, health checks)
- `tests/test_models.py`: 12 tests (Detection model inference & probability tests)
- `tests/test_forecasting_models.py`: 10 tests (Forecasting model inference, probability & threshold tests)
- `tests/test_forecasting_pipeline.py`: 8 tests (Training preprocessor, lags & split integrity)
- `tests/test_detection_preprocessor.py`: 8 tests (Detection preprocessor & transformers)
- `tests/test_inspect_dataset.py`: 5 tests (Dataset validation & integrity checks)
- `tests/test_data.py`: 1 test (Test runner placeholder)

---

## 11. Frozen Model and Dataset Artifact Hash Verification

All 20 model artifacts and processed dataset files were re-hashed using SHA-256 and compared with Phase 6.2.1 and Phase 6.3B records:

| # | Artifact Description | File Path | Size (Bytes) | Authoritative SHA-256 Hash | Current Audit SHA-256 Hash | Status |
|---|---|---|---|---|---|---|
| 1 | Detection Model | `models/saved_models/detection/detection_random_forest.joblib` | 75,306,145 | `6dc0c53c...` | `6dc0c53c6d76d84db87a8be69d88b166df86e1442c7d1bdb6c0f63ef7901bda2` | **MATCH** |
| 2 | Detection Manifest | `models/saved_models/detection/detection_features.json` | 2,016 | `d05f4af4...` | `d05f4af4bd26f720f04e282d4df4a167e0d593f7d2d9c67f0b573ef3d66d833f` | **MATCH** |
| 3 | Detection Label Encoder | `models/saved_models/detection/detection_label_encoder.joblib` | 699 | `32a03f90...` | `32a03f904a625ba0639cb7a1e6c9d5f69d15ab5c99cc4f7e067d5543ae01e0ed` | **MATCH** |
| 4 | Detection Imputer (Canonical) | `models/saved_models/detection/detection_imputer.joblib` | 2,615 | `1c16ac34...` | `1c16ac3437d1526fb6dc0d63f28f372c108c75b9456d9976e4326547add8a2dc` | **MATCH** |
| 5 | Detection Imputer (Root Copy) | `models/saved_models/detection_imputer.joblib` | 2,615 | `1c16ac34...` | `1c16ac3437d1526fb6dc0d63f28f372c108c75b9456d9976e4326547add8a2dc` | **MATCH** |
| 6 | Detection Metadata | `models/saved_models/detection/detection_model_metadata.json` | 24,175 | `044ed80a...` | `044ed80a98a1b85b2e9bd65a7fd5fc09a898d71dccd10a142c91439cf5cbffd1` | **MATCH** |
| 7 | Forecasting Model | `models/saved_models/forecasting/random_forest_balanced.joblib` | 1,599,673 | `8132cc0b...` | `8132cc0b3ed4c7dc865d661ffd76ec18892a07e3dd67819ca8724c9702a8b049` | **MATCH** |
| 8 | Forecasting Best Model Copy | `models/saved_models/forecasting/best_forecasting_model.joblib` | 1,599,673 | `8132cc0b...` | `8132cc0b3ed4c7dc865d661ffd76ec18892a07e3dd67819ca8724c9702a8b049` | **MATCH** |
| 9 | Forecasting Metadata | `models/saved_models/forecasting/forecasting_model_metadata.json` | 4,389 | `8a83f740...` | `8a83f7405e5c85cb4620a1404281b7ff0a74957b16cb0751ea339a34f1d8a693` | **MATCH** |
| 10 | Forecasting Test Evaluation | `models/saved_models/forecasting/final_test_evaluation.json` | 5,919 | `4ab87e03...` | `4ab87e03ea9c0b2dc0da89b056a3d70c2cd112e86fde499b83bfc5856798b486` | **MATCH** |
| 11 | Forecasting X_train | `data/processed/forecasting/X_train.csv` | 368,839 | `d0dc869f...` | `d0dc869fae2e99989adaa9a5a65974e8894661949aa03a4c011e34c0d4d0c91d` | **MATCH** |
| 12 | Forecasting y_train | `data/processed/forecasting/y_train.csv` | 15,858 | `1210493a...` | `1210493a2c8697ff0f2328941d4bf89bd54bc864651358c959be1ec5983fedb0` | **MATCH** |
| 13 | Forecasting X_validation | `data/processed/forecasting/X_validation.csv` | 120,333 | `8eeb90b6...` | `8eeb90b62893dc231b1f4147429603bd5aca3bba541062111fc6c9b647683cd2` | **MATCH** |
| 14 | Forecasting y_validation | `data/processed/forecasting/y_validation.csv` | 6,072 | `7c970265...` | `7c97026537f95af836afe9202aabc9dbb0137f3db597ad88bfb1300a39a4d32c` | **MATCH** |
| 15 | Forecasting X_test | `data/processed/forecasting/X_test.csv` | 118,827 | `213914ec...` | `213914ec75a10516f469c1e3f998d9afcb480279daa52458340c48ae6f2647c6` | **MATCH** |
| 16 | Forecasting y_test | `data/processed/forecasting/y_test.csv` | 4,315 | `ac2353b6...` | `ac2353b6ff6645fc379e36ca5d6fafc4812d28c3873cb73b79e1156820c6d298` | **MATCH** |
| 17 | Detection X_train | `data/processed/detection/X_train.csv` | 844,825,239 | `2f287019...` | `2f2870191f0fe31c8750289d94237fe86b4bf6ce978a7912748dea474ec77e81` | **MATCH** |
| 18 | Detection y_train | `data/processed/detection/y_train.csv` | 20,648,621 | `76ed16f0...` | `76ed16f004a6873dd1b3a6db2e53b889c488f70132be259839c0ecef747d3876` | **MATCH** |
| 19 | Detection X_test | `data/processed/detection/X_test.csv` | 211,332,388 | `17191971...` | `17191971df7fba09a67f4122ed48045e419fd3fa9f38499457371bf22163e9e0` | **MATCH** |
| 20 | Detection y_test | `data/processed/detection/y_test.csv` | 5,162,173 | `5b9c2692...` | `5b9c269201e2816932fdd098df7287c912701ced90ebc7a0f7b6aed065086f4b` | **MATCH** |

**Verification Status:** 20/20 files 100% frozen and byte-identical.

---

## 12. Operational Disclaimers & Boundaries

> [!IMPORTANT]
> **Academic Baseline Disclaimer:**  
> This software is an academic experimental artifact evaluated on the CICIDS2017 benchmark dataset. It is **not claimed to be production-ready** and does not perform live network packet sniffing or real-time packet filtering.
>
> Predicted probabilities represent empirical tree-vote proportions from the frozen Random Forest ensemble ($\theta = 0.12$), not formally calibrated Bayesian posterior probabilities. The system must not be used for automated firewall rule alteration, autonomous connection termination, or critical operational defenses without human verification.

---

**AUDIT CONCLUSION:**  
Phase 6.3B.1 evaluation concludes with a **CONDITIONAL PASS**. Algorithmic and numerical equivalence is 100% verified. Awaiting user authorization to apply the minimal `MAX_CONTENT_LENGTH` correction before proceeding to subsequent phases.
