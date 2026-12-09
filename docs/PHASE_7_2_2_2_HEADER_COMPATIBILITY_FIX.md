# Phase 7.2.2.2 — CICIDS2017 Duplicate Header Compatibility Fix Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Phase:** 7.2.2.2 — CICIDS2017 Duplicate Header Compatibility Fix  
**Date:** 2026-11-23  
**Status:** Completed and Verified  

---

## 1. Root Cause Analysis

During Phase 7.2.2.1 audit verification, authentic raw CICIDS2017 `MachineLearningCVE` CSV files were found to fail client-side pre-flight feature validation with:
```
Header Validation Failed: Missing 1 Required Model Features: ['Fwd Header Length.1']
```

### Technical Root Cause:
1. **Duplicate Columns in Dataset:** All 8 official raw CSV files from the CICIDS2017 `MachineLearningCVE` suite contain the header `"Fwd Header Length"` twice:
   - First occurrence: Column index 34
   - Second occurrence: Column index 55
2. **Pandas Training Ingestion Behavior:** During offline training, `pandas.read_csv()` automatically detected duplicate column names and renamed the second occurrence by appending `.1` (`"Fwd Header Length.1"`). The detection model was therefore trained on 70 features that explicitly include `"Fwd Header Length"` and `"Fwd Header Length.1"`.
3. **Frontend Inconsistency:** In Phase 7.2.2, `frontend/static/js/detection.js` trimmed whitespace but maintained literal strings without duplicate column deduplication. Consequently:
   - A `Set` of trimmed headers contained `"Fwd Header Length"` only once.
   - `"Fwd Header Length.1"` was absent from the set and reported as a missing feature.
   - `colIndexMap` mapped both column index 34 and index 55 to the single key `"Fwd Header Length"`, overwriting the first column's index.

---

## 2. Implementation Details

We implemented a targeted, pandas-compatible header normalization and deduplication engine in [frontend/static/js/detection.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/detection.js).

### 2.1. Core Algorithm: `normalizeAndDeduplicateHeaders(headers)`
```javascript
/**
 * Normalizes headers by trimming leading/trailing whitespace and deduplicating
 * repeated column names with pandas-compatible .1, .2, ... suffixes.
 * Handles collisions with existing literal suffixes without overwriting.
 *
 * @param {Array<string>} headers - Raw header array from CSV
 * @returns {Array<string>} Normalized and deduplicated header array
 */
function normalizeAndDeduplicateHeaders(headers) {
    if (!headers || !Array.isArray(headers)) return [];

    const assignedNames = new Set();
    const seenCounts = new Map();
    const normalized = [];

    for (let i = 0; i < headers.length; i++) {
        const raw = headers[i];
        const base = typeof raw === "string" ? raw.trim() : "";

        let finalName;
        if (!seenCounts.has(base) && !assignedNames.has(base)) {
            finalName = base;
            seenCounts.set(base, 0);
        } else {
            let count = (seenCounts.get(base) || 0) + 1;
            while (assignedNames.has(`${base}.${count}`)) {
                count++;
            }
            finalName = `${base}.${count}`;
            seenCounts.set(base, count);
        }

        assignedNames.add(finalName);
        normalized.push(finalName);
    }

    return normalized;
}
```

### 2.2. Unified Pipeline Integration
The exact same normalized header array is utilized across the entire pipeline:
1. **Pre-flight Validation (`validateCSVHeader`):** Deduplicates headers, computes feature coverage against `EXPECTED_70_FEATURES`, discovers extra columns, and identifies the target `Label` column.
2. **Feature Extraction (`extractFlowRecords`):** Uses the deduplicated headers to build `colIndexMap`:
   - `colIndexMap["Fwd Header Length"]` points to column 34.
   - `colIndexMap["Fwd Header Length.1"]` points to column 55.
   - Model receives distinct, uncorrupted values for both features without reusing or overwriting values.
3. **Pre-Flight Controller (`executePreFlightValidation`):** Computes `normalizedHeaders` once, saves it as `parsed.normalizedHeaders`, and passes it to both `validateCSVHeader` and `extractFlowRecords`.
4. **Data Export Integrity (`generateEnrichedCSV`):** Unmodified original headers and row data (`currentParsedData.headers`, `currentParsedData.rows`) are preserved during enriched CSV generation.

---

## 3. Duplicate-Header Mapping Examples

| Scenario | Input Raw Headers | Normalized Deduplicated Headers |
|---|---|---|
| **Raw CICIDS2017 Duplicate** | `["Destination Port", "Fwd Header Length", "Flow Duration", "Fwd Header Length"]` | `["Destination Port", "Fwd Header Length", "Flow Duration", "Fwd Header Length.1"]` |
| **Padded Whitespace** | `["  Fwd Header Length  ", "\tFwd Header Length "]` | `["Fwd Header Length", "Fwd Header Length.1"]` |
| **Triple Duplicate** | `["Feature", "Feature", "Feature", "Feature"]` | `["Feature", "Feature.1", "Feature.2", "Feature.3"]` |
| **Suffix Collision A** | `["Feature", "Feature.1", "Feature"]` | `["Feature", "Feature.1", "Feature.2"]` |
| **Suffix Collision B** | `["Feature.1", "Feature", "Feature"]` | `["Feature.1", "Feature", "Feature.2"]` |
| **Suffix Collision C** | `["Feature", "Feature.2", "Feature", "Feature"]` | `["Feature", "Feature.2", "Feature.1", "Feature.3"]` |
| **Pre-Normalized (Idempotent)**| `["Destination Port", "Fwd Header Length", "Fwd Header Length.1"]` | `["Destination Port", "Fwd Header Length", "Fwd Header Length.1"]` |

---

## 4. Automated Tests: [test_detection_ui.test.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_detection_ui.test.js)

9 new unit tests were added under a dedicated suite `CICIDS2017 Duplicate Header Compatibility (Phase 7.2.2.2)`:

```
TAP version 13
# Subtest: Attack Detection Interface Logic (Phase 7.2.2)
    # Existing Tests 1-20: All PASS
    ...
    # Subtest: CICIDS2017 Duplicate Header Compatibility (Phase 7.2.2.2)
        # Subtest: 21. Duplicate Fwd Header Length renames second occurrence to .1
        ok 1 - 21. Duplicate Fwd Header Length renames second occurrence to .1
        # Subtest: 22. Correct mapping of both duplicate columns without overwriting or reuse
        ok 2 - 22. Correct mapping of both duplicate columns without overwriting or reuse
        # Subtest: 23. Headers with leading and trailing whitespace normalize and deduplicate cleanly
        ok 3 - 23. Headers with leading and trailing whitespace normalize and deduplicate cleanly
        # Subtest: 24. Three or more occurrences of the same header receive sequential suffixes
        ok 4 - 24. Three or more occurrences of the same header receive sequential suffixes
        # Subtest: 25. Existing literal suffix collisions are avoided without overwriting
        ok 5 - 25. Existing literal suffix collisions are avoided without overwriting
        # Subtest: 26. Representative raw CICIDS2017 header passes full 70-feature validation
        ok 6 - 26. Representative raw CICIDS2017 header passes full 70-feature validation
        # Subtest: 27. Correct inference payload construction from raw CICIDS2017 header
        ok 7 - 27. Correct inference payload construction from raw CICIDS2017 header
        # Subtest: 28. Ground-truth Label completely excluded from inference record
        ok 8 - 28. Ground-truth Label completely excluded from inference record
        # Subtest: 29. Regression test: idempotent on pre-normalized headers
        ok 9 - 29. Regression test: idempotent on pre-normalized headers
    ok 9 - CICIDS2017 Duplicate Header Compatibility (Phase 7.2.2.2)
1..1
# tests 29 (in test_detection_ui.test.js) + 9 (in test_dashboard_js.test.js) = 38 total JS tests
# suites 10
# pass 38
# fail 0
# duration_ms 1725.4709
```

---

## 5. Real Dataset Verification Across All 8 CSV Files

We verified `detection.validateCSVHeader` and `detection.extractFlowRecords` against the actual raw headers of all 8 files in `data/raw/MachineLearningCSV/MachineLearningCVE/`:

| File Name | Raw Headers | Features Found | Missing Features | Extra Columns | `Fwd Header Length` Index | `Fwd Header Length.1` Index | Validation Status |
|---|---|---|---|---|---|---|---|
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Monday-WorkingHours.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |
| `Wednesday-workingHours.pcap_ISCX.csv` | 79 | **70 / 70** | **0** | 8 | 34 | 55 | **PASS** |

### Verification Observations:
- **100% Feature Recognition:** All 8 official CSV files pass pre-flight validation out-of-the-box.
- **Zero Missing Features:** None of the 70 required features are missing.
- **Constant Features Identified:** The 8 zero-variance constant features dropped during training are identified as extra columns and do not impede validation.
- **Clean Label Isolation:** Ground-truth `Label` column is detected and stripped from all model input records.
- **No Data Loss:** Distinct values at column 34 and column 55 are accurately mapped to their corresponding model features.

---

## 6. Regression and Integrity Checks

### 6.1. Python Test Suite
Executed: `python -m unittest discover -s tests -v`
```
Ran 122 tests in 10.418s

OK
```
All 122 backend tests (Flask routes, detection service, forecasting service, upload size enforcement, cold-start telemetry) continue to pass.

### 6.2. JavaScript Test Suite
Executed: `node --test tests/test_dashboard_js.test.js tests/test_detection_ui.test.js`
```
# tests 38
# suites 10
# pass 38
# fail 0
```
All 38 frontend tests pass without failure or warnings.

### 6.3. Frozen Artifact SHA-256 Hash Verification
Executed: `scratch/check_all_hashes.py`
```
PASS: Detection Model (Size: 75,306,145 B, Hash: 6dc0c53c6d76d84d...)
PASS: Detection Manifest (Size: 2,016 B, Hash: d05f4af4bd26f720...)
PASS: Detection Label Encoder (Size: 699 B, Hash: 32a03f904a625ba0...)
PASS: Detection Imputer (Canonical) (Size: 2,615 B, Hash: 1c16ac3437d1526f...)
PASS: Detection Imputer (Root Copy) (Size: 2,615 B, Hash: 1c16ac3437d1526f...)
PASS: Detection Metadata (Size: 24,175 B, Hash: 044ed80a98a1b85b...)
PASS: Forecasting Model (Size: 1,599,673 B, Hash: 8132cc0b3ed4c7dc...)
PASS: Forecasting Best Model Copy (Size: 1,599,673 B, Hash: 8132cc0b3ed4c7dc...)
PASS: Forecasting Metadata (Size: 4,389 B, Hash: 8a83f7405e5c85cb...)
PASS: Forecasting Test Evaluation (Size: 5,919 B, Hash: 4ab87e03ea9c0b2d...)
PASS: Forecasting X_train (Size: 368,839 B, Hash: d0dc869fae2e9998...)
PASS: Forecasting y_train (Size: 15,858 B, Hash: 1210493a2c8697ff...)
PASS: Forecasting X_validation (Size: 120,333 B, Hash: 8eeb90b62893dc23...)
PASS: Forecasting y_validation (Size: 6,072 B, Hash: 7c97026537f95af8...)
PASS: Forecasting X_test (Size: 118,827 B, Hash: 213914ec75a10516...)
PASS: Forecasting y_test (Size: 4,315 B, Hash: ac2353b6ff6645fc...)
PASS: Detection X_train (Size: 844,825,239 B, Hash: 2f2870191f0fe31c...)
PASS: Detection y_train (Size: 20,648,621 B, Hash: 76ed16f004a6873d...)
PASS: Detection X_test (Size: 211,332,388 B, Hash: 17191971df7fba09...)
PASS: Detection y_test (Size: 5,162,173 B, Hash: 5b9c269201e28169...)

ALL 20 ARTIFACTS VERIFIED AND 100% UNTOUCHED.
```

### 6.4. Decision Threshold Integrity
The forecasting decision threshold remains strictly frozen at:
$$\theta = 0.12$$
All detection classification thresholds remain the default argmax of ensemble tree votes over the 15 classes.

---

## 7. Conclusion

Phase 7.2.2.2 successfully resolved the duplicate header compatibility defect. The Attack Detection interface now seamlessly accepts authentic raw CICIDS2017 `MachineLearningCVE` CSV files directly from the original benchmark dataset with 100% feature coverage and complete data integrity.
