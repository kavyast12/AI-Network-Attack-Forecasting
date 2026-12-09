# Phase 7.4.3 — Final Semantic and Integrity Audit Report

**Status:** Completed and Verified  
**Date:** November 24, 2026  
**Audit Targets:** `src/app/routes.py`, `src/app/services.py`, `src/database/db.py`, `tests/test_history_api.py`, SQLite Schema  
**Related Documents:** 
- [PHASE_7_4_1_HISTORY_DATABASE_DESIGN.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_7_4_1_HISTORY_DATABASE_DESIGN.md)
- [PHASE_7_4_2_DATABASE_IMPLEMENTATION.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_7_4_2_DATABASE_IMPLEMENTATION.md)
- [PHASE_7_4_3_HISTORY_API_IMPLEMENTATION.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_7_4_3_HISTORY_API_IMPLEMENTATION.md)

---

## 1. Executive Summary

This focused semantic and integrity audit evaluates the Phase 7.4.3 History Service and REST API integration against scientific candor standards, strict parameter validation rules, transactional failure recovery, data privacy mandates, and model artifact immutability.

### Audit Summary:
1. **Forecasting Score Terminology:** Confirmed that raw Random Forest `predict_proba` outputs represent uncalibrated ensemble tree-vote fractions ($\frac{1}{N} \sum I(\text{tree}_i(x) = 1)$), not calibrated Bayesian posterior probabilities. Implemented `model_decision_score` as the primary, preferred field across inference responses, persistence functions, and database schemas, while preserving `attack_probability` strictly as a backward-compatible alias.
2. **Strict Boolean Opt-In Validation:** Implemented `_parse_save_history_opt_in()` in `src/app/routes.py`. Verified that standard programmatic `/api/forecast` requests execute completely in-memory with zero database writes. Validated that accepted values (`true`, `false`, `1`, `0`) are handled consistently across query parameters and JSON bodies, and that ambiguous strings (e.g. `"yes"`, `"maybe"`, `"truth"`, `"2"`, `2`, `-1`) and contradictory inputs are strictly rejected with HTTP 400 `ValidationError`.
3. **Transaction Rollback & Failure Tolerance:** Verified that database write failures roll back both master and child rows atomically without creating corrupt or partial records. Verified that model inference returns HTTP 200 with complete predictions, setting `history_saved: false` and providing an informative `persistence_warning`.
4. **Summary Metric Completeness vs. Detail Capping:** Confirmed that detection master statistics (`total_flows`, `benign_count`, `malicious_count`, `attack_rate`, and `class_distribution`) represent **100% of evaluated flows**, while child threat records in `detection_threat_records` are capped at exactly 1,000 to mitigate SQLite bloat.
5. **Data Minimization & Privacy:** Verified that no raw IP addresses or raw CSV payload bytes are persisted in any history table.
6. **Artifact Integrity:** All 20 frozen machine learning models, encoders, scalers, metadata files, and evaluation splits remain 100% untouched with matching SHA-256 hashes. The frozen operating threshold remains strictly $\theta = 0.12$.

---

## 2. Forecasting Score Terminology Audit

### 2.1 Scientific Candor and Underlying Model Physics
The 1-minute attack forecasting model (`random_forest_balanced.joblib`) is a Balanced Random Forest Classifier comprising 100 decision trees trained on resampled 60-second temporal windows. When `predict_proba()` is evaluated on a feature vector:
$$\text{Score}(x) = \frac{1}{100} \sum_{i=1}^{100} I\left(\text{Tree}_i(x) = 1\right)$$
- This score is strictly the **fraction of ensemble trees voting that an attack will occur in window $W_{t+1}$**.
- Because tree-vote fractions are uncalibrated and biased by class rebalancing, calling this value a "probability" implies a calibrated Bayesian likelihood that the model does not possess.
- The system evaluates binary alert status by comparing this score against the frozen operating threshold $\theta = 0.12$:
$$\text{Alert}(x) = \begin{cases} \text{ATTACK FORECAST} & \text{if } \text{Score}(x) \ge 0.12 \\ \text{NORMAL TRAFFIC} & \text{if } \text{Score}(x) < 0.12 \end{cases}$$

### 2.2 Occurrence Identification and Remediation

| File | Line | Previous Usage | Audit Action / Remediation |
|---|---|---|---|
| `src/app/services.py` | 426-433 | `"attack_probability": prob_val` | Added `"model_decision_score": prob_val` as primary field; documented `"attack_probability"` as backward-compatible alias. |
| `src/app/services.py` | 510, 531 | `score = float(p.get("model_decision_score", p.get("attack_probability", 0.0)))` | Verified priority given to `model_decision_score`. |
| `src/database/db.py` | 160 | `model_decision_score REAL NOT NULL` | Verified schema uses `model_decision_score` as primary column name. |
| `src/database/db.py` | 498 | `score = float(wr.get("model_decision_score", ...))` | Verified insert function consumes `model_decision_score`. |
| `src/database/db.py` | 630-631 | `wd["attack_probability"] = wd.get("model_decision_score", 0.0)` | Exposes `attack_probability` alias alongside `model_decision_score` on detail queries for compatibility. |
| `src/app/routes.py` | 184-192 | Docstring for `/forecast` | Updated docstring to clarify threshold applies to uncalibrated Random Forest tree votes. |
| `src/app/routes.py` | 250-256 | Docstring for `/forecast/upload` | Clarified score represents ensemble tree-vote fraction. |
| `tests/test_history_api.py` | 258, 432 | `assertEqual(w[0]["model_decision_score"], ...)` | Verified test asserts on primary `model_decision_score` field. |

---

## 3. JSON Forecasting History Opt-In Audit

### 3.1 Policy and In-Memory Default
- **Normal Request Behavior:** Programmatic requests to `POST /api/forecast` execute entirely in-memory. No rows are inserted into `forecasting_history` or `forecasting_window_records`.
- **Purpose:** Protects SQLite database size and prevents session flooding caused by high-frequency automated telemetry probes, health monitors, or demo presets.
- **Opt-in Trigger:** Persistence is executed only when `save_history` is explicitly set to true.

### 3.2 Strict Parameter Parsing & Validation Implementation
Implemented `_parse_save_history_opt_in(request, payload)` in [src/app/routes.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/routes.py):

```python
def _parse_save_history_opt_in(req, payload: Any) -> Tuple[bool, Optional[str]]:
    # 1. Query parameter validation
    query_raw = req.args.get("save_history")
    parsed_query = None
    if query_raw is not None:
        q_val = str(query_raw).strip().lower()
        if q_val in ("true", "1"):
            parsed_query = True
        elif q_val in ("false", "0"):
            parsed_query = False
        else:
            return False, f"Invalid value for 'save_history' query parameter: '{query_raw}'. Expected 'true', 'false', '1', or '0'."

    # 2. JSON body validation
    body_raw = payload.get("save_history") if isinstance(payload, dict) else None
    parsed_body = None
    if body_raw is not None:
        if isinstance(body_raw, bool):
            parsed_body = body_raw
        elif isinstance(body_raw, int) and body_raw in (0, 1):
            parsed_body = bool(body_raw)
        elif isinstance(body_raw, str):
            b_val = body_raw.strip().lower()
            if b_val in ("true", "1"):
                parsed_body = True
            elif b_val in ("false", "0"):
                parsed_body = False
            else:
                return False, f"Invalid value for 'save_history' in JSON body: '{body_raw}'. Expected true, false, 1, or 0."
        else:
            return False, f"Invalid type for 'save_history' in JSON body: '{type(body_raw).__name__}'. Expected boolean."

    # 3. Conflict resolution
    if parsed_query is not None and parsed_body is not None:
        if parsed_query != parsed_body:
            return False, "Conflicting 'save_history' values provided: query parameter and JSON body do not match."
        return parsed_query, None
    elif parsed_query is not None:
        return parsed_query, None
    elif parsed_body is not None:
        return parsed_body, None

    return False, None
```

### 3.3 Audit Verification of Opt-In Behaviors

| Test Scenario | Input | Expected Outcome | Audit Result |
|---|---|---|---|
| Normal Request | `POST /api/forecast` (no flag) | 200 OK, 0 DB rows created, `session_id` omitted | **PASS** |
| Ambiguous Query | `?save_history=maybe` | 400 Bad Request, `ValidationError` | **PASS** |
| Ambiguous Query | `?save_history=yes` | 400 Bad Request, `ValidationError` | **PASS** |
| Ambiguous Body | `{"save_history": "truth"}` | 400 Bad Request, `ValidationError` | **PASS** |
| Ambiguous Integer | `{"save_history": 2}` | 400 Bad Request, `ValidationError` | **PASS** |
| Conflicting Params | `?save_history=true` + `{"save_history": false}` | 400 Bad Request, `ValidationError` | **PASS** |
| Valid False | `?save_history=false` / `{"save_history": 0}` | 200 OK, 0 DB rows created | **PASS** |
| Valid True (Query) | `?save_history=1` / `?save_history=true` | 200 OK, DB session created, `history_saved: true` | **PASS** |
| Valid True (Body) | `{"save_history": true}` / `{"save_history": 1}` | 200 OK, DB session created, `history_saved: true` | **PASS** |

---

## 4. Failure Handling, Rollback, and Data Privacy Audit

### 4.1 Master/Detail Transaction Rollback
- In `src/database/db.py`, `create_detection_session` and `create_forecasting_session` wrap all insert statements inside `with conn:`.
- If an insertion error occurs on a child threat flow or window record (e.g. constraint violation or type mismatch), SQLite executes a complete rollback. Neither the master session nor any child records are committed. Verified in `test_detection_transaction_rollback_on_failure` and `test_forecasting_transaction_rollback_on_failure`.

### 4.2 Non-Blocking Failure Tolerance
- Decoupled persistence guarantees that database write issues (e.g. disk full, file locked) never disrupt model inference:
  - `POST /api/detect`: Returns HTTP 200 with full predictions, `session_id: null`, `history_saved: false`, and `persistence_warning: "Inference succeeded, but audit history could not be saved to database."`. Verified in `test_detection_persistence_failure_tolerance`.
  - `POST /api/forecast/upload`: Returns HTTP 200 with full predictions, diagnostics, and latest forecast, with `history_saved: false` and `persistence_warning`. Verified in `test_forecast_upload_persistence_failure_tolerance`.

### 4.3 Master Summary Completeness vs. Detail Capping
- **Capping Rule:** `MAX_DETECTION_DETAIL_RECORDS = 1000`. Detail records in `detection_threat_records` are capped at 1,000.
- **Master Metrics:** Calculated across **100% of the input flows**.
- **Audit Verification (`test_detection_summary_totals_represent_all_flows_when_capped`):**
  - Input: 1,200 flows (1,050 malicious, 150 benign).
  - Persisted master: `total_flows = 1200`, `benign_count = 150`, `malicious_count = 1050`, `attack_rate = 87.5%`, `class_distribution = {"DDoS": 1050, "BENIGN": 150}`.
  - Detail table: exactly 1,000 rows stored.
  - Drill-down response: `threats_capped = true`.

### 4.4 Data Minimization and Privacy Verification
- Checked schema information (`PRAGMA table_info`) across all 4 history tables: `detection_history`, `detection_threat_records`, `forecasting_history`, `forecasting_window_records`.
- Zero occurrences of `source_ip`, `destination_ip`, `src_ip`, `dest_ip`, or raw network payload columns exist. Verified in `test_no_ip_addresses_stored`.

---

## 5. Comprehensive Verification Test Battery

### 5.1 Test Results Summary

| Test Suite | Module / Command | Tests | Status | Execution Time |
|---|---|---|---|---|
| **History API Tests** | [tests/test_history_api.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_history_api.py) | 15 | **PASS** | 4.08s |
| **Database Foundation Tests** | [tests/test_database.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_database.py) | 13 | **PASS** | 2.56s |
| **Full Python Regression Suite** | `python -m unittest discover -s tests -v` | 150 | **PASS** | 16.45s |
| **Frontend JavaScript Suite** | `node --test` | 59 | **PASS** | 4.66s |
| **20 Frozen ML Artifact Hashes** | `scratch/check_all_hashes.py` | 20 | **PASS** | 10.85s |

### 5.2 20 Frozen Artifact Hash Integrity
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

---

## 6. Audit Verdict and Phase 7.4.4 Readiness

### 6.1 Audit Verdict: **FULL PASS**
- All semantic requirements are satisfied.
- Score terminology candor is enforced.
- Strict boolean validation on opt-in persistence is active.
- Master/detail rollback and fault-tolerant inference are confirmed.
- Zero data privacy violations or artifact mutations detected.

### 6.2 Remaining Limitations & Phase 7.4.4 Scope
- **Frontend Unmodified:** In compliance with audit instructions, `frontend/templates/history.html` remains the static placeholder and `history.js` has not yet been authored.
- **Phase 7.4.4 Next Steps:** Upon approval, implement the interactive History user interface featuring dual subsystem navigation tabs (Detection vs Forecasting), summary metric KPI cards, asynchronous searching/filtering, pagination, drill-down inspection modals (Chart.js attack doughnut charts and forecast timeline charts), and cascading deletion prompts.
