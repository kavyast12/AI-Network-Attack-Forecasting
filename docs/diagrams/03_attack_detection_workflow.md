# Diagram 3: Flow Attack Detection Runtime Workflow

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Document:** `docs/diagrams/03_attack_detection_workflow.md`  
**Phase:** 8.4.2 — Academic Architecture and Workflow Diagrams  

---

## 1. Flow Attack Detection Runtime Workflow Diagram

```mermaid
flowchart TD
    %% User Inputs
    subgraph Ingestion["1. Flow Input Ingestion"]
        InpA["Single Flow Manual Triage\n(JSON via /detection Web Form)"]
        InpB["Batch Flow File Upload\n(JSON Array / CSV via POST /api/detect)"]
    end

    %% API Gateway & Routing
    subgraph APIGateway["2. API Gateway & Validation Layer (Flask)"]
        EP["Flask Endpoint: POST /api/detect\n(in src/app/routes.py)"]
        SvcCall["Invoke DetectionService Singleton\n(in src/app/services.py)"]
        
        ValFormat{"Payload Format Valid?\n(JSON Object or Array)"}
        ValCols{"All 70 Required Features Present?\n(Check vs. expected_features list)"}
        Reorder["Feature Reordering\nAlign columns strictly to trained 70-feature matrix"]
        
        Err400_A["Return HTTP 400\nValidationError: Invalid payload format"]
        Err400_B["Return HTTP 400\nValidationError: Missing required features"]
    end

    InpA & InpB --> EP --> SvcCall --> ValFormat
    ValFormat -->|No| Err400_A
    ValFormat -->|Yes| ValCols
    ValCols -->|No| Err400_B
    ValCols -->|Yes| Reorder

    %% Preprocessing & Inference
    subgraph PreprocAndInference["3. Preprocessing & Vectorized Model Inference"]
        ToNum["Numeric Conversion & Sanitation\n(Convert strings to float64, map inf to NaN)"]
        Impute["Median Imputation\nApply frozen SimpleImputer (models/detection_imputer.pkl)"]
        
        RF["Random Forest Multi-Class Inference\nmodels/detection_rf_model.pkl (100 Trees, max_depth=25)"]
        
        Proba["Compute Model Output Score Vector (Tree-Vote Proportions)\nP(c | X_flow) = (1/100) * Σ I(Tree_b(X) = c) for c ∈ 0..14\n(Raw uncalibrated ensemble tree-vote fractions)"]
        Argmax["Argmax Decision Rule\nPredicted Integer Class: c* = argmax P(c | X_flow)"]
        Decode["Label Decoding\nTransform integer c* to textual attack signature\nusing frozen LabelEncoder (models/detection_label_encoder.pkl)"]
        Conf["Extract Winning Model Prediction Score\nModel Output Score = P(c* | X_flow)\n(Uncalibrated tree-vote fraction)"]
    end

    Reorder --> ToNum --> Impute --> RF --> Proba --> Argmax --> Decode --> Conf

    %% Alert Generation Logic
    subgraph AlertGen["4. Threat Evaluation & Alert Dispatch (AlertService)"]
        CheckThreat{"Any Malicious Flows Detected?\n(malicious_count > 0)"}
        
        subgraph Heuristics["Operational Severity Assessment (P-OTH)"]
            CritCheck{"Severe Category or Large Burst?\nCategory ∈ {DDoS, Bot, Infiltration}\nOR malicious_count >= 5\nOR attack_rate > 5.0%"}
            SevCrit["Assign Severity: CRITICAL\nGenerate Alert ID: alt_det_*\nTitle: High-Severity Intrusion Incident"]
            SevWarn["Assign Severity: WARNING\nGenerate Alert ID: alt_det_*\nTitle: Isolated Threat Signatures Detected"]
            SevInfo["Assign Severity: INFO\n(Clean session: 0 threats detected)\nSuppressed by default unless enabled"]
        end
        
        Dedup["Session-Anchored SHA-256 Fingerprinting\nCompute hash: SHA256(subsystem + session_id + flow_count)\nPrevents duplicate alert creation on re-evaluation"]
    end

    Conf --> CheckThreat
    CheckThreat -->|Yes| CritCheck
    CheckThreat -->|No| SevInfo
    CritCheck -->|Yes| SevCrit
    CritCheck -->|No| SevWarn
    SevCrit & SevWarn & SevInfo --> Dedup

    %% Persistence Layer
    subgraph Persistence["5. SQLite Audit Persistence Layer (db.py)"]
        MasterRec["Insert Master Record into detection_history:\n(session_id, filename, total_flows, malicious_count, status='COMPLETED')"]
        ChildRec["Insert Threat Details into detection_threat_records:\n(session_id, flow_index, predicted_label, confidence)\nForeign Key ON DELETE CASCADE"]
        AlertRec["Insert System Alert into system_alerts:\n(alert_id, session_id, source='DETECTION', severity, title, is_read=0)"]
    end

    Dedup --> MasterRec
    MasterRec --> ChildRec & AlertRec

    %% Client Response
    subgraph Output["6. Client Presentation Tier"]
        JSONResp["Emit HTTP 200 JSON Response:\n{ status: 'success', session_id, total_flows, malicious_count,\n  predictions: [...], alerts_generated: N }"]
        UIRender["Update Frontend UI Elements:\n- Threat Classification Badges (RED / GREEN)\n- Multi-Class Confidence Meter\n- Dynamic Alert Notification Banners\n- History Audit Table Refresh"]
    end

    AlertRec & ChildRec --> JSONResp --> UIRender
```

---

## 2. Step-by-Step Runtime Walkthrough

### Step 1: Ingestion & Route Dispatch
- The user or external system initiates a detection request by either:
  1. Filling the manual 70-feature form on the `/detection` web interface.
  2. Sending an asynchronous JSON payload or CSV file via HTTP `POST /api/detect`.
- Flask routes the incoming request to `api.detect` within [`src/app/routes.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/routes.py), which hands the unparsed payload to the thread-safe `DetectionService` singleton.

### Step 2: Strict Input Validation & Matrix Reordering
- The service validates that the payload is structured as an object or list of dictionaries.
- The input is converted into a pandas DataFrame. The service checks the columns against `expected_features` (70 statistical flow metrics).
- If any required feature is missing, the request is immediately rejected with an HTTP 400 `ValidationError` and an explanatory error message, preventing unhandled runtime exceptions.
- The DataFrame columns are strictly reordered to match the exact feature order established during training.

### Step 3: Preprocessing & Random Forest Inference
- Values are converted to 64-bit floating point numbers. Any $\pm\infty$ occurrences are replaced with `NaN`.
- The frozen median imputer (`models/detection_imputer.pkl`) fills any missing values using precomputed training medians.
- The 100 de-correlated decision trees within `models/detection_rf_model.pkl` evaluate the feature vector.
- Each tree votes for one of the 15 classes. The votes are summarized as an ensemble tree-vote proportion vector:
  $$P(c \mid X_{\text{flow}}) = \frac{1}{100} \sum_{b=1}^{100} I(T_b(X_{\text{flow}}) = c)$$
  These represent raw Random Forest model outputs and have not necessarily been calibrated as true probabilities.
- An argmax operation determines the predicted integer class $c^*$, which is mapped back to the textual attack signature (`BENIGN`, `DDoS`, `PortScan`, `Bot`, etc.) via `models/detection_label_encoder.pkl`.

### Step 4: Operational Threat Assessment & Alert Heuristics
- If any malicious flows are flagged (`malicious_count > 0`), the request is passed to `AlertService`:
  - **CRITICAL Alert:** Triggered if any identified attack belongs to severe categories (`DDoS`, `Bot`, or `Infiltration`), or if the malicious count exceeds 5 flows, or if the malicious flow rate exceeds 5.0% of the session.
  - **WARNING Alert:** Triggered for smaller, isolated attack signatures (e.g., 1–4 PortScan or Brute Force flows).
  - **INFO Alert:** Generated for 100% clean benign sessions (suppressed by default to prevent alert fatigue).
- A deterministic SHA-256 fingerprint is computed from the session ID, flow count, and threat count. This guarantees that re-evaluating the same session will not generate duplicate alerts.

### Step 5: Relational Audit Persistence
- A master session record is inserted into `detection_history`.
- For each malicious flow detected, an individual record is inserted into `detection_threat_records`, storing the exact flow index, predicted label, and model prediction score (stored in the schema's 'confidence' column as an uncalibrated vote fraction). This table enforces `ON DELETE CASCADE` linked to the master session.
- Any generated alerts are stored in `system_alerts`.

### Step 6: Presentation & Dashboard Updates
- The endpoint emits an HTTP 200 JSON response containing complete session diagnostics and predictions.
- The client-side JavaScript updates the user interface: threat pills turn red, the multi-class confidence breakdown is visualized, and new alerts appear immediately in the top navigation badge.

---

## 3. Engineering Viva Preparation: Key Concepts

1. **Why 70 features instead of all 83 CICFlowMeter features?**  
   *Answer:* The original raw dataset contains 83 columns. Thirteen columns were removed because they represent non-generalizable network identifiers (`Source IP`, `Destination IP`, `Timestamp`, `Flow ID`, `Source Port`). Including raw IP addresses causes the model to memorize specific testbed machines instead of learning generalizable traffic behaviors.
2. **What does "Argmax Decision Rule" mean?**  
   *Answer:* The Random Forest model outputs 15 vote percentages (one for each possible class). The argmax function simply picks the specific class that received the highest percentage of votes:
   $$\hat{c} = \arg\max_{c \in \{0, \dots, 14\}} P(c \mid X_{\text{flow}})$$
3. **What happens if a user submits a CSV with missing values?**  
   *Answer:* The system uses a frozen median imputer (`detection_imputer.pkl`). During model training, the median value of every feature across the benign and attack training data was recorded. Any missing cell in user input is automatically filled with that specific feature's training median, guaranteeing the model never crashes due to `NaN` values.
4. **Are the detection prediction scores and confidence values calibrated probabilities?**  
   *Answer:* No. The class scores and confidence values are raw Random Forest tree-vote proportions (the fraction of the 100 decision trees voting for that class). They are model outputs and have not necessarily been calibrated as true statistical probabilities. We candidly recognize them as uncalibrated tree votes rather than claiming calibrated confidence.
