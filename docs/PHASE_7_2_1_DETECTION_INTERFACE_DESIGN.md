# Phase 7.2.1 — Attack Detection Interface: API and Workflow Inspection Design Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Component:** Attack Detection Interface Design & API Contract Audit  
**Date:** November 23, 2026 (Updated: Phase 7.2.1.1)  
**Status:** **DESIGN & INSPECTION ONLY (NO CODE MODIFIED)**

---

## 1. Executive Summary & Objective

Phase 7.2.1 establishes the technical architecture, API integration contract, and user workflow for Phase 7.2 (Attack Detection Interface). The objective is to design a clean, responsive, and robust frontend interface on `/detection` that connects network flow inputs to the existing frozen Random Forest detection model via `POST /api/detect`.

This phase is **inspection and design only**. No application code, frontend templates, backend routes, tests, or model artifacts were modified.

---

## 2. Current Implementation Inspection

The following components were audited:

1. **Frontend Template ([frontend/templates/detection.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/detection.html)):**
   - Extends `base.html`.
   - Features engine specification cards: Model architecture (`Random Forest 100 Trees`), Input feature dimension (`70 Flow Statistics`), Class count (`15 Categories`), and API endpoint (`POST /api/detect`).
   - Dynamic status indicator (`#det-page-status`) connected to `/api/health`.
   - Currently contains a static placeholder card (`.content-card`) marked for replacement in Phase 7.2.2.
2. **Backend Route Handler ([src/app/routes.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/routes.py)):**
   - `@main_bp.route("/detection")` renders `detection.html`.
   - `@api_bp.route("/detect", methods=["POST"])` provides the detection REST endpoint.
   - Enforces `is_json` validation, error handling, and delegates inference to `DetectionService.detect_flows()`.
3. **Application Service ([src/app/services.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/services.py)):**
   - `DetectionService` manages a singleton instance of `DetectionPredictor`.
   - Handles wrapped single-dict (`{"flow": {...}}`), wrapped batch (`{"flows": [...]}`), unwrapped dict, and raw list payloads.
   - Validates that all 70 expected features are present in the input DataFrame.
   - Computes integer class indices, decoded attack strings, attack boolean flags, confidence scores, and full 15-class probability distributions.
4. **Model Inference Wrapper ([src/models/predict.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/models/predict.py)):**
   - `DetectionPredictor._validate_and_format_input()`:
     * Enforces the exact 70 feature manifest order.
     * Silently ignores extra columns not in the 70 feature list.
     * Converts $\pm\infty$ to `NaN`.
     * Imputes `NaN` using training-fitted median imputer (`detection_imputer.joblib`).
     * Verifies all values are finite float32 before calling `RandomForestClassifier.predict()`.
5. **Detection Model Metadata & Artifacts:**
   - Manifest: [models/saved_models/detection/detection_features.json](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/detection_features.json) (70 features).
   - Metadata: [models/saved_models/detection/detection_model_metadata.json](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/detection_model_metadata.json) (15 classes, 100 trees, max depth 25, balanced weights).
   - Label Encoder: [models/saved_models/detection/detection_label_encoder.joblib](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/detection_label_encoder.joblib).
   - Median Imputer: [models/saved_models/detection/detection_imputer.joblib](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/detection_imputer.joblib).

---

## 3. Detection API Contract & Schema Specifications

### 3.1 Endpoint Specifications
- **URL:** `/api/detect`
- **HTTP Method:** `POST`
- **Request Headers:** `Content-Type: application/json`

### 3.2 Supported Request JSON Payloads
The backend accepts four equivalent JSON formats:

```json
// Option A: Wrapped Batch (Recommended for CSV uploads)
{
  "flows": [
    { "Destination Port": 80, "Flow Duration": 120500, ... },
    { "Destination Port": 443, "Flow Duration": 54000, ... }
  ]
}

// Option B: Wrapped Single Flow
{
  "flow": { "Destination Port": 80, "Flow Duration": 120500, ... }
}

// Option C: Direct Array
[
  { "Destination Port": 80, "Flow Duration": 120500, ... }
]

// Option D: Direct Single Flow
{ "Destination Port": 80, "Flow Duration": 120500, ... }
```

### 3.3 Exact 70 Required Features (Canonical Names & Sequence)
The model expects exactly 70 numerical features matching [models/saved_models/detection/detection_features.json](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/detection_features.json):

```
 1. Destination Port             25. Fwd IAT Min                 49. ECE Flag Count
 2. Flow Duration                26. Bwd IAT Total               50. Down/Up Ratio
 3. Total Fwd Packets            27. Bwd IAT Mean                51. Average Packet Size
 4. Total Backward Packets       28. Bwd IAT Std                 52. Avg Fwd Segment Size
 5. Total Length of Fwd Packets  29. Bwd IAT Max                 53. Avg Bwd Segment Size
 6. Total Length of Bwd Packets  30. Bwd IAT Min                 54. Fwd Header Length.1
 7. Fwd Packet Length Max        31. Fwd PSH Flags               55. Subflow Fwd Packets
 8. Fwd Packet Length Min        32. Fwd URG Flags               56. Subflow Fwd Bytes
 9. Fwd Packet Length Mean       33. Fwd Header Length           57. Subflow Bwd Packets
10. Fwd Packet Length Std        34. Bwd Header Length           58. Subflow Bwd Bytes
11. Bwd Packet Length Max        35. Fwd Packets/s               59. Init_Win_bytes_forward
12. Bwd Packet Length Min        36. Bwd Packets/s               60. Init_Win_bytes_backward
13. Bwd Packet Length Mean       37. Min Packet Length           61. act_data_pkt_fwd
14. Bwd Packet Length Std        38. Max Packet Length           62. min_seg_size_forward
15. Flow Bytes/s                 39. Packet Length Mean          63. Active Mean
16. Flow Packets/s               40. Packet Length Std           64. Active Std
17. Flow IAT Mean                41. Packet Length Variance      65. Active Max
18. Flow IAT Std                 42. FIN Flag Count              66. Active Min
19. Flow IAT Max                 43. SYN Flag Count              67. Idle Mean
20. Flow IAT Min                 44. RST Flag Count              68. Idle Std
21. Fwd IAT Total                45. PSH Flag Count              69. Idle Max
22. Fwd IAT Mean                 46. ACK Flag Count              70. Idle Min
23. Fwd IAT Std                  47. URG Flag Count
24. Fwd IAT Max                  48. CWE Flag Count
```

### 3.4 Data Validation & Preprocessing Rules
- **Missing Required Features:** If any of the 70 features are missing, `DetectionService` rejects the entire request with `HTTP 400` (`error_type: "ValidationError"`).
- **Extra Columns:** Any extra columns in the request payload (such as `Label`, `Source IP`, `Timestamp`, or constant features) are automatically ignored by `DetectionPredictor` when slicing `X[self.expected_features]`.
- **Infinities ($\pm\infty$):** Converted to `NaN` by `DetectionPredictor`.
- **Missing Values (`NaN` / `null`):** Replaced with pre-computed training medians using `detection_imputer.joblib`.
- **Non-Numeric Values:** If a value cannot be parsed as a float, `pandas`/`numpy` raises a `ValueError`, returning `HTTP 400` (`ValidationError`).

### 3.5 Response Structure (HTTP 200 OK)
```json
{
  "status": "success",
  "count": 1,
  "predictions": [
    {
      "index": 0,
      "predicted_label": "BENIGN",
      "predicted_class_index": 0,
      "is_attack": false,
      "confidence": 0.9850,
      "class_probabilities": {
        "BENIGN": 0.9850,
        "Bot": 0.0010,
        "DDoS": 0.0005,
        "DoS GoldenEye": 0.0005,
        "DoS Hulk": 0.0005,
        "DoS Slowhttptest": 0.0005,
        "DoS slowloris": 0.0005,
        "FTP-Patator": 0.0005,
        "Heartbleed": 0.0005,
        "Infiltration": 0.0005,
        "PortScan": 0.0080,
        "SSH-Patator": 0.0005,
        "Web Attack - Brute Force": 0.0005,
        "Web Attack - SQL Injection": 0.0005,
        "Web Attack - XSS": 0.0005
      }
    }
  ]
}
```

---

## 4. Dataset Compatibility: Raw CICIDS2017 vs. 70 Model Features

An empirical inspection of raw CICIDS2017 CSV files in `data/raw/` revealed the following exact column relationships:

```mermaid
flowchart LR
    RawCSV["Raw CICIDS2017 CSV (79 Columns)"]
    WhiteStrip["Header Whitespace Normalization (.trim())"]
    
    SubFeatures["70 Standard Flow Features"]
    DroppedConst["8 Zero-Variance Constant Columns"]
    DroppedLabel["1 Ground-Truth 'Label' Column"]
    
    RF["Frozen Random Forest Model (70 Features)"]

    RawCSV --> WhiteStrip
    WhiteStrip --> SubFeatures
    WhiteStrip --> DroppedConst
    WhiteStrip --> DroppedLabel
    SubFeatures --> RF
```

### Qualified Compatibility Findings:
1. **Header Whitespace Normalization:** Raw CICIDS2017 CSV headers contain leading spaces (e.g. `' Destination Port'`, `' Flow Duration'`). If sent without trimming, the model cannot find the features and rejects the request. **Trimming header whitespace is strictly mandatory.**
2. **The 8 Constant Columns:** Dropped during training because they had zero variance across the training split:
   - `Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`.
   - These 8 constant features are **not required** by the predictor.
3. **The `Label` Column:** Contains ground-truth annotations (e.g. `BENIGN`, `DDoS`, `Web Attack – Brute Force`). The `Label` column is **strictly excluded** from every model inference request. If present, it is stored in a separate client-side data structure solely for post-inference evaluation (e.g. confusion matrix, true/false positive counters).
4. **All 70 Features Present:** Every single one of the 70 required features is present in the raw MachineLearningCVE CSV files after header whitespace trimming.
5. **Compatibility Summary:** The raw CSV files are **compatible with the model feature schema after header normalization and validation**. They cannot be submitted raw without this client-side extraction and normalization step.

---

## 5. Proposed Frontend Detection Workflow & Architecture

To support both ad-hoc flow triage and batch evaluation, the Detection interface will feature two interactive inspection modes:

```mermaid
flowchart TD
    User([User on /detection]) --> ModeSelect{Select Inspection Mode}

    subgraph ModeA [Mode A: Single-Flow Demonstration Triage]
        A1["Form Input with Key Flow Parameters"]
        A2["Demonstration Preset Selector (Illustrative Inputs)"]
        A3["Submit Single Flow to POST /api/detect"]
        A4["Display Classification & Tree-Vote Confidence Bar"]
    end

    subgraph ModeB [Mode B: Batch CSV Upload & Triage]
        B1["Drag & Drop CSV File"]
        B2["Client-Side Pre-Flight Header Validation"]
        B3["Validation Summary Banner (Valid vs Missing Cols)"]
        B4["Chunked Streaming Transmission (500 flows/batch)"]
        B5["Real-Time Progress Bar & Failure Guardrails"]
        B6["Triage KPI Counters & Attack Breakdown Doughnut"]
        B7["Filterable & Searchable Flow Results Table"]
        B8["Export Predictions to Enriched CSV"]
    end

    ModeSelect --> ModeA
    ModeSelect --> ModeB
```

### Detailed Step-by-Step Workflow:
1. **Open Attack Detection (`/detection`):** User lands on the page. The system verifies engine readiness via `GET /api/health` and displays the specification cards.
2. **Select CSV File:** User drags-and-drops or browses for a `.csv` file in the batch inspection dropzone.
3. **Pre-Flight Validation:** Client-side JavaScript parses the header line:
   - Strips leading/trailing whitespace.
   - Verifies all 70 required features are present.
   - Checks if ground-truth `Label` column is present (extracts it into a separate evaluation array).
4. **Display Validation Diagnostics:**
   - If columns are missing: Displays an alert modal highlighting missing columns and blocks submission.
   - If valid: Displays total parsed rows, extra ignored columns, and unlocks the "Run Flow Triage" button.
5. **Submit Valid Records via Chunked Batches:**
   - To prevent browser thread lockup or payload limit errors, the client slices the parsed rows into batches of **500 records**.
   - Sends consecutive `POST /api/detect` requests with progress updates: `"Triaging flows: 1,500 / 5,000 (30%)..."`.
   - Preserves original row order strictly.
6. **Display Prediction Results:**
   - **Triage Summary KPIs:** Total Flows, Total Benign, Total Attacks, Attack Rate (%).
   - **Ground-Truth Evaluation (if `Label` exists):** Displays empirical test accuracy, true positives, and false alarm rate on the uploaded batch.
   - **Attack Distribution Chart:** Doughnut chart illustrating the breakdown across the 14 attack families.
   - **Interactive Results Table:** Paginated, filterable table showing Index, Predicted Class, Attack Flag (Crimson/Emerald badge), Confidence %, and Top 3 Class Probabilities.
7. **Export Results:** User clicks "Download Enriched CSV" to download the results containing original flow attributes alongside predicted classes and confidence scores.

---

## 6. Pre-Flight Validation Strategy

To provide rapid feedback without consuming backend bandwidth or crashing with 400 errors:

```javascript
// Pre-flight header validation pseudo-contract
function validateDetectionCSVHeader(rawHeaders) {
    const cleanedHeaders = rawHeaders.map(h => h.trim());
    const missing = EXPECTED_70_FEATURES.filter(f => !cleanedHeaders.includes(f));
    const hasLabel = cleanedHeaders.includes("Label") || cleanedHeaders.includes("label");
    const extra = cleanedHeaders.filter(h => !EXPECTED_70_FEATURES.includes(h) && h !== "Label");

    return {
        isValid: missing.length === 0,
        missingFeatures: missing,
        hasGroundTruthLabel: hasLabel,
        extraColumnsCount: extra.length,
        extraColumns: extra
    };
}
```

---

## 7. Performance & Batching Limitations

1. **Request Payload Bounds:**
   - `MAX_CONTENT_LENGTH = 64 MiB` is enforced by Flask.
   - A JSON payload of 500 flow dictionaries is approximately `1.0 MB` to `1.2 MB`, well within safe memory and network constraints.
   - A chunk size of **500 records** allows smooth UI progress rendering without freezing the browser DOM or overwhelming the server.
2. **Inference Latency:**
   - Random Forest model (100 trees, 70 features) evaluates ~500 records in roughly 40–80 milliseconds on CPU.
   - Total throughput is expected to exceed 5,000–8,000 flows per second.
3. **Large File Handling:**
   - For files exceeding 25,000 records, the client will warn the user and offer a sample inspection mode (e.g. first 5,000 records) to maintain responsive in-browser rendering.

---

## 8. Proposed Files for Modification in Phase 7.2.2

| File Path | Planned Nature of Modification |
|---|---|
| [frontend/templates/detection.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/detection.html) | Replace placeholder card with dual-mode inspection interface (Single-Flow preset form + Batch CSV dropzone, KPI cards, results table, export button). |
| [frontend/static/css/style.css](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/css/style.css) | Add styles for file dropzone, upload progress bar, triage summary badges, confidence meters, and results table. |
| [frontend/static/js/detection.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/detection.js) | New dedicated client controller: CSV parsing, header pre-flight validation, chunked `POST /api/detect` streaming, table rendering, and CSV export. |
| [tests/test_routes.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_routes.py) | Add automated tests for `/detection` template rendering and batch detection flow behaviors. |
| [tests/test_detection_ui.test.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_detection_ui.test.js) | Add Node.js unit tests for header validation, chunking, and triage telemetry logic. |

---

## 9. Design Clarifications and Implementation Safeguards

To prevent operational ambiguity, misinterpretation of model outputs, or data leakage, Phase 7.2.2 will implement the following safeguards:

### 9.1 CSV Schema Compatibility and Target Isolation
1. **Header Normalization:** The client parser must trim leading and trailing whitespace from every column name before checking feature membership.
2. **Strict Target Label Isolation:**
   - If the raw CSV contains a `Label` column, that column must **never** be included in the flow feature dictionaries sent to `POST /api/detect`.
   - The ground-truth label values must be extracted and held in an isolated client-side evaluation array indexed strictly by original row index.
   - If ground-truth labels are present, the UI may display an optional post-classification evaluation panel (Accuracy, False Positive Count, False Negative Count).
3. **Constant Features Excluded:** The 8 constant columns dropped during training are stripped from inference payloads.
4. **Numeric Coercion & Imputation:**
   - Numerical fields must be parsed to floating-point numbers.
   - If values contain `NaN`, empty strings, or $\pm\infty$, the backend median imputer handles them gracefully.
   - If a row contains unparseable non-numeric text in any required feature, the client validation identifies the row index and rejects the batch before submission.

### 9.2 Model Score Interpretation (Tree-Vote Estimates vs. Calibrated Probabilities)
1. **Tree-Vote Fractions:** The output confidence scores and class probability estimates returned by `POST /api/detect` represent **empirical Random Forest decision-tree vote fractions**, not formally calibrated Bayesian probabilities.
2. **Interface Presentation:**
   - The UI will explicitly label scores as *"Model Confidence (Tree Vote Fraction)"* rather than *"Attack Probability"*.
   - Tooltips and disclaimers will state that a high confidence score reflects high tree agreement within the trained feature space, not a certified real-world likelihood of a live intrusion.

### 9.3 Single-Flow Demonstration Presets
1. **Illustrative Demonstration Only:** Any quick-fill preset buttons in the manual inspection interface (e.g. *"Sample Benign Flow"*, *"Sample High-Rate Flow"*) must be explicitly designated as **illustrative demonstration inputs**.
2. **No Attack Signature Claims:** The interface will not describe preset values as verified attack signatures or production intrusion rules.
3. **Transparency:** Presets will be annotated with a disclaimer stating they represent sample synthetic flow attributes designed to exercise the classifier.

### 9.4 Robust Batch-Processing Safeguards
1. **Deterministic Chunking (500 Records):**
   - Ingestion will process records in sequential slices of exactly 500 records to prevent memory exhaustion and respect Flask request boundaries.
   - Original row sequence will be strictly preserved across all chunks.
2. **Transaction State & Failure Accounting:**
   - The client will track processed chunk indices: `processed_count`, `failed_count`, and `total_records`.
   - If an intermediate chunk fails (e.g. network timeout or 503 error), the client will halt processing, display a retry prompt for that specific slice, and **never** silently discard records or mark incomplete jobs as successful.
   - The UI will explicitly indicate partial state: *"Triaging halted: 1,500 / 3,000 records processed (1 failed chunk)"*.
3. **Export Integrity Safeguards:**
   - If processing is incomplete, the "Export CSV" button will be disabled or will present an explicit confirmation modal warning that only partially triaged records are available for export.
   - Exported CSVs will include status indicators per row (`SUCCESS` vs `FAILED/UNPROCESSED`).

---

## 10. Strict Constraints Checklist

- [x] **Inspection and Design Only:** No application code, templates, or tests modified in this turn.
- [x] **No Model Retraining:** Models remain 100% frozen.
- [x] **No API Changes:** Existing `POST /api/detect` JSON schema remains untouched.
- [x] **No Feature Invention:** All 70 features mapped 1:1 to `detection_features.json`.
- [x] **Phase 7.2.2 Not Started:** Implementation deferred until user approval of this clarified design.

---

## 11. Conclusion & Recommendation

The clarified design provides a rigorous, fail-safe blueprint for Phase 7.2.2. By strictly isolating target labels, enforcing 500-record sequential chunking, accurately representing tree-vote scores, and requiring pre-flight header whitespace trimming, the interface ensures robust operation on CICIDS2017 flow data while protecting system stability.

The design is finalized and standing by for user review and authorization to proceed with Phase 7.2.2 implementation.
