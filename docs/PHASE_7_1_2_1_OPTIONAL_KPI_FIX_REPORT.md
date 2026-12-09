# Phase 7.1.2.1 — Optional KPI Missing-Value Correction Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Component:** Optional KPI (`forecasted_attack_windows`) Handling  
**Date:** November 23, 2026  
**Status:** **COMPLETE & VERIFIED**

---

## 1. Executive Summary

Phase 7.1.2.1 resolved an edge-case data integrity issue in [frontend/static/js/dashboard.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js) where the optional `forecasted_attack_windows` metric fell back to numeric `0` when the backend omitted the field. In operational environments, displaying `0` for unmeasured or missing data creates a false sense of certainty (falsely implying zero attacks were forecasted when in reality the metric was simply not provided).

The logic was corrected to strictly distinguish between genuine numeric zero and missing/invalid data:
- **Genuine non-negative number:** Displays actual value (e.g. `0` $\to$ `"0"`, `5` $\to$ `"5"`).
- **Missing, null, or invalid data:** Displays `"N/A"`.
- **API Failure:** Displays `"Unavailable"`.

All 4 test scenarios were verified in [tests/test_dashboard_js.test.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_dashboard_js.test.js) (9/9 JS unit tests passing). All 122 Python regression tests pass cleanly, and all 20 model and dataset SHA-256 hashes remain 100% frozen.

---

## 2. Changes Implemented

### 2.1 Dashboard Script Correction ([frontend/static/js/dashboard.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js))

1. **Validation in `applyMetricsData(data)`:**
   ```javascript
   // Determine forecasted_attack_windows KPI:
   // If present and a valid non-negative finite number, display formatted number (including genuine 0).
   // If missing, null, or invalid, display "N/A".
   let windowsVal = null;
   const rawWindows = data.forecasted_attack_windows !== undefined
       ? data.forecasted_attack_windows
       : data.forecasted_windows_count;

   if (
       typeof rawWindows === "number" &&
       Number.isFinite(rawWindows) &&
       !Number.isNaN(rawWindows) &&
       rawWindows >= 0
   ) {
       windowsVal = rawWindows;
   }

   // Update KPI Element
   if (kpiWindows) {
       kpiWindows.textContent = windowsVal !== null ? windowsVal.toLocaleString() : "N/A";
   }
   ```
2. **Failure Handling in `applyMetricsError()`:**
   ```javascript
   function applyMetricsError() {
       ...
       if (kpiWindows) kpiWindows.textContent = "Unavailable";
       ...
   }
   ```

---

## 3. Test Coverage & Verification

### 3.1 JavaScript Unit Tests (`tests/test_dashboard_js.test.js`)
Executed via Node.js native test runner:
```bash
node --test tests/test_dashboard_js.test.js
```
**Outcome:** **9 tests passed / 0 failed / 0 skipped (17.4 ms)**

| # | Test Scenario | Input Payload | Expected Output | Actual Output | Status |
|---|---|---|---|---|---|
| 1 | **Field present with value 0** | `{ ..., forecasted_attack_windows: 0 }` | `"0"` | `"0"` | **PASS** |
| 2 | **Field present with positive value** | `{ ..., forecasted_attack_windows: 5 }` | `"5"` | `"5"` | **PASS** |
| 3 | **Field missing** | `{ total_flows_inspected: 50, ... }` | `"N/A"` | `"N/A"` | **PASS** |
| 4 | **Field null or invalid** | `{ forecasted_attack_windows: null }`<br>`{ forecasted_attack_windows: "invalid" }`<br>`{ forecasted_attack_windows: -1 }`<br>`{ forecasted_attack_windows: NaN }` | `"N/A"`<br>`"N/A"`<br>`"N/A"`<br>`"N/A"` | `"N/A"`<br>`"N/A"`<br>`"N/A"`<br>`"N/A"` | **PASS** |
| 5 | **API Failure Recovery** | `applyMetricsError()` | `"Unavailable"` | `"Unavailable"` | **PASS** |

### 3.2 Python Full Regression Suite
Executed via Python 3.13:
```bash
python -m unittest discover -s tests -v
```
**Outcome:** **122 tests passed / 0 failed / 0 errors (3.914 seconds)**
- All route, security, imputer, forecasting, and regression tests pass without issue.

---

## 4. Frozen Artifact Verification

All 20 model binaries, metadata files, and processed dataset splits match expected SHA-256 hashes and file sizes:

| # | Artifact Description | File Path | Expected SHA-256 | Actual SHA-256 | Status |
|---|---|---|---|---|---|
| 1 | Detection Model | `models/saved_models/detection/detection_random_forest.joblib` | `6dc0c53c...` | `6dc0c53c...` | **MATCH** |
| 2 | Detection Manifest | `models/saved_models/detection/detection_features.json` | `d05f4af4...` | `d05f4af4...` | **MATCH** |
| 3 | Detection Label Encoder | `models/saved_models/detection/detection_label_encoder.joblib` | `32a03f90...` | `32a03f90...` | **MATCH** |
| 4 | Detection Imputer (Canonical) | `models/saved_models/detection/detection_imputer.joblib` | `1c16ac34...` | `1c16ac34...` | **MATCH** |
| 5 | Detection Imputer (Root Copy) | `models/saved_models/detection_imputer.joblib` | `1c16ac34...` | `1c16ac34...` | **MATCH** |
| 6 | Detection Metadata | `models/saved_models/detection/detection_model_metadata.json` | `044ed80a...` | `044ed80a...` | **MATCH** |
| 7 | Forecasting Model | `models/saved_models/forecasting/random_forest_balanced.joblib` | `8132cc0b...` | `8132cc0b...` | **MATCH** |
| 8 | Forecasting Best Model Copy | `models/saved_models/forecasting/best_forecasting_model.joblib` | `8132cc0b...` | `8132cc0b...` | **MATCH** |
| 9 | Forecasting Metadata | `models/saved_models/forecasting/forecasting_model_metadata.json` | `8a83f740...` | `8a83f740...` | **MATCH** |
| 10 | Forecasting Test Evaluation | `models/saved_models/forecasting/final_test_evaluation.json` | `4ab87e03...` | `4ab87e03...` | **MATCH** |
| 11 | Forecasting X_train | `data/processed/forecasting/X_train.csv` | `d0dc869f...` | `d0dc869f...` | **MATCH** |
| 12 | Forecasting y_train | `data/processed/forecasting/y_train.csv` | `1210493a...` | `1210493a...` | **MATCH** |
| 13 | Forecasting X_validation | `data/processed/forecasting/X_validation.csv` | `8eeb90b6...` | `8eeb90b6...` | **MATCH** |
| 14 | Forecasting y_validation | `data/processed/forecasting/y_validation.csv` | `7c970265...` | `7c970265...` | **MATCH** |
| 15 | Forecasting X_test | `data/processed/forecasting/X_test.csv` | `213914ec...` | `213914ec...` | **MATCH** |
| 16 | Forecasting y_test | `data/processed/forecasting/y_test.csv` | `ac2353b6...` | `ac2353b6...` | **MATCH** |
| 17 | Detection X_train | `data/processed/detection/X_train.csv` | `2f287019...` | `2f287019...` | **MATCH** |
| 18 | Detection y_train | `data/processed/detection/y_train.csv` | `76ed16f0...` | `76ed16f0...` | **MATCH** |
| 19 | Detection X_test | `data/processed/detection/X_test.csv` | `17191971...` | `17191971...` | **MATCH** |
| 20 | Detection y_test | `data/processed/detection/y_test.csv` | `5b9c2692...` | `5b9c2692...` | **MATCH** |

**Forecasting Decision Threshold:** Confirmed maintained at $\theta = 0.12$.

---

## 5. Conclusion

Phase 7.1.2.1 is complete. The optional KPI card strictly reflects genuine backend metrics when present and accurately communicates missing, invalid, or failed API states without fabricating numeric values.
