# SIH26153 Comprehensive Gap Analysis & System Evolution Blueprint
## AI-Based Network Attack Forecasting from Network Traffic Data
### Smart India Hackathon 2026 — Problem Statement SIH26153

---

## Executive Summary

This document presents a comprehensive, read-only technical audit and gap analysis evaluating the existing **AI-Based Network Attack Forecasting System** against the rigorous requirements of **Smart India Hackathon 2026 Problem Statement SIH26153: *"AI based Network Attack Forecasting from Network Traffic Data"***.

### Existing System Overview
The existing production codebase represents an engineered, validated, and offline-capable cybersecurity system built on Python 3.13 and Flask, featuring:
1. **Flow-Level Attack Detection Engine:** A 15-class Random Forest classifier trained on 70 numerical flow features extracted from the CICIDS2017 benchmark dataset, delivering 99.79% overall multi-class test accuracy.
2. **Temporal Window Attack Forecasting Engine:** A macroscopic temporal forecasting model aggregating flow statistics into 60-second consecutive intervals ($W_t, W_{t-1}, W_{t-2}$) generating 29 aggregate features (14 base, 8 lag1, 4 lag2, 3 delta) to predict binary attack occurrence in the immediately subsequent 60-second window ($W_{t+1}$), operating at a validation-selected decision threshold of $\theta = 0.12$.
3. **Enterprise Telemetry & Persistence Layer:** An operational SQLite audit database, real-time alert dispatching service, synchronized dashboard metrics, and interactive HTML5/JavaScript dashboard.
4. **Verification Status:** Backed by 227 automated Python unit/integration tests and 135 Node.js frontend tests.

### Strategic Objective for SIH26153
The core mandate of SIH26153 moves beyond reactive flow classification and simple 1-step tabular temporal forecasting. SIH26153 demands an **agentic World Model** capable of:
- Learning continuous and latent network state dynamics over time;
- Unrolling future network behavior through multi-step ($K$-step) forward rollouts;
- Simulating adversary kill-chain progression across standardized **MITRE ATT&CK** stages;
- Generating actionable, human-interpretable explanations (SHAP / feature attribution);
- Ingesting raw multi-modal traffic formats (PCAP, live telemetry streams, and CSV);
- Providing rigorous benchmarking against linear baselines (Logistic Regression) with precision, recall, F1, and false positive rate metrics.

---

## Requirement-by-Requirement Gap Matrix

| Req # | SIH26153 Core Requirement | Implementation Status | Key Existing Modules | Codebase Evidence | Core Technical Gap / Evolution Need |
|:---:|---|:---:|---|---|---|
| **1** | **Network Traffic Ingestion (CSV, PCAP, Telemetry)** | **Partially Implemented** | `src/data/forecasting_aggregator.py`<br>`src/app/routes.py` | Chunked CSV reader (`chunksize=100000`), 13 required columns. Non-CSV upload rejected. | Raw PCAP/PCAPNG packet parser and real-time streaming telemetry interface (NetFlow/IPFIX/socket). |
| **2** | **Flow-Level Feature Extraction** | **Implemented** | `src/data/detection_preprocessor.py`<br>`models/saved_models/detection/detection_features.json` | 70 statistical flow features (lengths, IATs, TCP flags, packet rates, byte rates). | Online flow assembler if parsing live raw packet streams directly. |
| **3** | **Packet-Level Feature Extraction** | **Missing** | `src/database/db.py`<br>`src/app/alert_service.py` | Payload storage strictly prohibited by design (`Zero payload retention`). | Header inspect, byte-entropy, inter-arrival time sequences, TCP window dynamics, payload n-grams. |
| **4** | **Network State Representation** | **Partially Implemented** | `src/data/forecasting_aggregator.py` | 29 macroscopic traffic statistics across 60s windows ($W_t, W_{t-1}, W_{t-2}$). | Graph-based network topology state ($G_t = (V, E)$) and continuous latent state embeddings ($s_t \in \mathbb{R}^d$). |
| **5** | **Temporal Learning & State Transitions** | **Partially Implemented** | `src/forecasting/train.py`<br>`src/forecasting/predict.py` | Static lag features fed to tabular Random Forest classifier. | Dynamic temporal state transitions: Recurrent State-Space Model (RSSM), LSTM/GRU, or Temporal Transformer. |
| **6** | **World Model Architecture** | **Missing** | N/A (Current system is a discriminative classifier) | Discriminative tree ensemble mapping tabular features directly to binary labels. | Triad World Model: Observation encoder $p(s_t \mid o_{\le t})$, Latent transition dynamics $q(s_{t+1} \mid s_t)$, Prediction head. |
| **7** | **K-Step Forward Simulation** | **Missing** | `src/forecasting/predict.py` | Hardcoded 1-step lookahead horizon ($W_{t+1}$). No rollout loop. | Autoregressive forward simulator unrolling $K$ steps ($t+1, \dots, t+K$) in latent state space. |
| **8** | **Future Attack Probability Prediction** | **Implemented** | `src/forecasting/predict.py`<br>`models/saved_models/forecasting/forecasting_model_metadata.json` | Output uncalibrated tree-vote score compared against $\theta = 0.12$. | Multi-step probability curve $[P(A_{t+1}), \dots, P(A_{t+K})]$ and probability calibration. |
| **9** | **MITRE ATT&CK Stage Prediction** | **Missing** | `models/saved_models/detection/detection_classes.json` | 15 specific CICIDS2017 attack types (DDoS, PortScan, Bot, Patator). | Mapping to MITRE Enterprise Tactics (Reconnaissance, Initial Access, Lateral Movement, Exfiltration, Impact). |
| **10** | **Explainability** | **Missing** | `models/saved_models/forecasting/forecasting_model_metadata.json` | Global Gini feature importance recorded at train time; no instance explanations. | Per-prediction explainability (TreeSHAP / KernelSHAP / Integrated Gradients) in API and dashboard. |
| **11** | **Logistic Regression Baseline** | **Implemented** | `src/forecasting/train.py`<br>`src/forecasting/evaluate.py` | Default and Balanced Logistic Regression models trained, evaluated, and saved. | Retain and report LR baseline alongside new World Model benchmarks. |
| **12** | **Evaluation (Precision, Recall, F1, FPR)** | **Implemented** | `src/forecasting/evaluate.py`<br>`docs/PHASE_8_2_5_FINAL_ACCURACY_REPORT.md` | Full confusion matrix, Precision, Recall, F1, FPR, ROC-AUC, PR-AUC calculated. | Extend evaluation harness to $K$-step trajectory fidelity and multi-horizon F1/FPR curves. |
| **13** | **Working Offline Dashboard & Pipeline** | **Implemented** | `frontend/`<br>`src/app/`<br>`src/forecasting/train.py` | Flask UI, vanilla JS, Chart.js (offline), SQLite database, deterministic training pipeline. | Interactive simulation UI for $K$-step rollouts, SHAP waterfall cards, and MITRE kill-chain progression views. |

---

## Detailed Technical Audit of Core Requirements

---

### Requirement 1: Network Traffic Ingestion from CSV, PCAP, and Telemetry

#### Status
**Partially Implemented**

#### Existing Files and Functions Supporting It
- `src/data/forecasting_aggregator.py`: `ForecastingAggregator.process_csv(file_path)`
- `src/app/routes.py`: Endpoint `POST /api/forecast/upload`
- `tests/test_forecasting_aggregator.py`: `test_non_csv_file_rejection()`

#### Codebase Evidence
In `src/data/forecasting_aggregator.py`, the ingestion pipeline explicitly processes CSV streams in bounded memory chunks:
```python
# Lines 21-39 in src/data/forecasting_aggregator.py
REQUIRED_COLUMNS = [
    'Timestamp', 'Source IP', 'Destination IP', 'Source Port',
    'Destination Port', 'Protocol', 'Flow Duration', 'Total Fwd Packets',
    'Total Backward Packets', 'Total Length of Fwd Packets',
    'Total Length of Bwd Packets', 'Flow Bytes/s', 'Flow Packets/s'
]

# Lines 110-125 in src/data/forecasting_aggregator.py
for chunk in pd.read_csv(file_path, chunksize=self.chunksize, usecols=lambda c: c.strip() in REQUIRED_COLUMNS_SET):
    # Validates timestamps and parses formats (%d/%m/%Y %H:%M:%S and %Y-%m-%d %H:%M:%S)
```
In `src/app/routes.py` (lines 142–158), file uploads are restricted to CSV files:
```python
if not file.filename.endswith('.csv'):
    return jsonify({'error': 'Only CSV files are supported'}), 400
```
Furthermore, `tests/test_forecasting_aggregator.py` enforces that non-CSV extensions or binary formats throw a validation error.

#### Technical Gap & What Needs to Be Developed
1. **PCAP & PCAPNG Ingestion Engine:** The system lacks packet capture decoding libraries (e.g., `scapy`, `dpkt`, or `pyshark`). Raw `.pcap` files cannot currently be ingested. A dedicated `PcapIngestionService` must be developed to read raw Ethernet/IP frames, reassemble TCP sessions, and generate bidirectional flow summaries.
2. **Streaming Telemetry Ingestion:** The current architecture operates via synchronous batch HTTP requests. It lacks asynchronous streaming listeners (e.g., NetFlow v5/v9, IPFIX, or UDP syslog socket listeners) to consume live network telemetry directly from switches or routers.

---

### Requirement 2: Flow-Level Feature Extraction

#### Status
**Implemented**

#### Existing Files and Functions Supporting It
- `src/data/detection_preprocessor.py`: `DetectionPreprocessor.preprocess_flow()`, `preprocess_batch()`
- `models/saved_models/detection/detection_features.json`: Definition of the 70 canonical flow features
- `src/app/routes.py`: Endpoint `POST /api/detect`

#### Codebase Evidence
The system incorporates an extensive flow feature pipeline capable of validating, cleaning, imputing, and standardizing 70 statistical flow metrics:
```json
// models/saved_models/detection/detection_features.json
[
  "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
  "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Fwd Packet Length Max",
  "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
  "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
  "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
  "Fwd IAT Total", "Bwd IAT Total", "Fwd PSH Flags", "Bwd PSH Flags",
  "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
  "Packet Length Min", "Packet Length Max", "Packet Length Mean", "FIN Flag Count",
  "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
  "URG Flag Count", "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size",
  ...
]
```
In `src/data/detection_preprocessor.py`, missing values, infinite float values (`np.inf`, `-np.inf`), and numerical type conversions are handled deterministically:
```python
# Lines 72-88 in src/data/detection_preprocessor.py
def preprocess_flow(self, flow_dict: dict) -> np.ndarray:
    # Extracts 70 required features in canonical order
    # Replaces inf/-inf with feature-wise finite bounds
    # Applies standard scaling via saved scaler parameters
```

#### Technical Gap & What Needs to Be Developed
- The current implementation expects flow statistics to be pre-calculated (as produced by CICFlowMeter).
- **Online Flow Assembler:** To support raw PCAP and telemetry streams, an in-memory session tracking table (5-tuple hashing: Source IP, Destination IP, Source Port, Destination Port, Protocol) is required to aggregate packet timings into these 70 flow metrics in real time.

---

### Requirement 3: Packet-Level Feature Extraction

#### Status
**Missing**

#### Existing Files and Functions Supporting It
- `src/database/db.py`: Line 14 ("Zero payload retention design principle")
- `src/app/alert_service.py`: Line 19 ("Security note: payload content is not stored")

#### Codebase Evidence
The existing codebase was architecturally restricted to flow-level and temporal-window metadata. In `src/database/db.py`:
```python
# Line 14 in src/database/db.py
# Schema Design Note: Zero payload retention for privacy and storage efficiency.
# Only flow statistics, predictions, and metadata are persisted.
```
No parser or extractor exists in the workspace that extracts individual packet headers, TCP options, IP TTL distributions, payload byte entropy, or payload n-grams.

#### Technical Gap & What Needs to Be Developed
1. **Packet Header Extractor:** Capture per-packet sequences within each flow:
   - Packet Inter-Arrival Time (IAT) sequence ($[\Delta t_1, \Delta t_2, \dots, \Delta t_m]$)
   - Packet size trajectory ($[L_1, L_2, \dots, L_m]$)
   - TCP window advertisement variations and TCP flag transitions.
2. **Payload Entropy & Structural Profiling:** Compute Shannon entropy per packet payload:
   $$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
   to identify encrypted tunnels, packed shellcode, or high-entropy command-and-control beacons without violating privacy compliance.

---

### Requirement 4: Network State Representation

#### Status
**Partially Implemented**

#### Existing Files and Functions Supporting It
- `src/data/forecasting_aggregator.py`: `ForecastingAggregator.aggregate_windows()`
- `src/forecasting/predict.py`: `ForecastingPredictor.predict_from_features()`

#### Codebase Evidence
The current system represents the state of the network at time window $t$ as a vector of 29 aggregate scalar metrics across 60-second intervals:
```python
# Lines 145-185 in src/data/forecasting_aggregator.py
# Base features (14 features):
#   flow_count, total_fwd_pkts, total_bwd_pkts, total_bytes, fwd_bytes,
#   bwd_bytes, avg_flow_duration, flow_rate, byte_rate, packet_rate,
#   unique_src_ips, unique_dst_ips, unique_src_ports, unique_dst_ports
# Lag-1 features (8 features):
#   flow_count_lag1, total_fwd_pkts_lag1, total_bwd_pkts_lag1, total_bytes_lag1, ...
# Lag-2 features (4 features):
#   flow_count_lag2, total_bytes_lag2, unique_src_ips_lag2, unique_dst_ips_lag2
# Delta features (3 features):
#   flow_count_delta_1, total_bytes_delta_1, unique_dst_ips_delta_1
```

#### Technical Gap & What Needs to Be Developed
While 29 macroscopic statistics capture global network traffic surges, they do not constitute a complete **Network State Representation** for cyber reasoning:
1. **Topological Graph Representation:** Real network states are inherently relational graphs $G_t = (V_t, E_t)$, where vertices $V_t$ represent IP endpoints/subnets (with attributes such as OS, open ports, role) and directed edges $E_t$ represent active communication flows (with flow rate, volume, protocol attributes).
2. **Continuous Latent State Embedding:** A state representation module (e.g., Graph Neural Network / Node2Vec or Autoencoder) is required to map high-dimensional traffic distributions into a compact latent vector:
   $$s_t = \text{Encoder}(G_t, X_t) \in \mathbb{R}^d$$
   preserving host connectivity, vulnerability posture, and communication density.

---

### Requirement 5: Temporal Learning and Network-State Transitions

#### Status
**Partially Implemented**

#### Existing Files and Functions Supporting It
- `src/data/forecasting_aggregator.py`: Sliding window aggregation with 1-lag and 2-lag temporal feature computation.
- `src/forecasting/train.py`: Model training on temporally partitioned Friday data.
- `src/forecasting/predict.py`: `ForecastingPredictor` scoring consecutive windows.

#### Codebase Evidence
The current model uses explicit manual lag features ($W_{t-1}, W_{t-2}$) and backward difference deltas ($\Delta_1 = W_t - W_{t-1}$) to inject temporal information into a static tabular classifier:
```python
# Lines 200-220 in src/data/forecasting_aggregator.py
df['flow_count_lag1'] = df['flow_count'].shift(1)
df['flow_count_lag2'] = df['flow_count'].shift(2)
df['flow_count_delta_1'] = df['flow_count'] - df['flow_count_lag1']
```
This is evaluated strictly using chronological partitions (first 70% train, next 15% validation, final 15% test) to prevent temporal lookahead leakage.

#### Technical Gap & What Needs to Be Developed
- A static tree ensemble with fixed lag columns does not learn dynamic temporal transition laws.
- **Dynamic Transition Function:** The system requires a parametric state transition model:
  $$s_{t+1} \sim P(s_{t+1} \mid s_t, a_t)$$
  modeled via a Recurrent Neural Network (LSTM/GRU), Recurrent State-Space Model (RSSM), or Temporal Graph Transformer capable of modeling non-linear state drifts and multi-step dynamics.

---

### Requirement 6: World Model Architecture

#### Status
**Missing**

#### Existing Files and Functions Supporting It
- N/A. (The current forecasting system is a tabular discriminative classifier: `RandomForestClassifier` / `LogisticRegression`).

#### Codebase Evidence
In `src/forecasting/train.py`:
```python
# Lines 95-104 in src/forecasting/train.py
models = {
    'random_forest_balanced': RandomForestClassifier(
        n_estimators=100, max_depth=10, min_samples_split=5,
        min_samples_leaf=2, class_weight='balanced', random_state=42, n_jobs=-1
    )
}
```
The current model takes pre-computed input vector $x_t \in \mathbb{R}^{29}$ and outputs an uncalibrated probability scalar $y_{t+1} \in [0, 1]$. It contains no world representation, observation model, or transition environment model.

#### Technical Gap & What Needs to Be Developed
To satisfy SIH26153, the system must implement a true **World Model architecture** (sensu Ha & Schmidhuber, Hafner et al. Dreamer):
1. **Observation/Representation Model:**
   $$z_t \sim q_\phi(z_t \mid o_{\le t})$$
   Encodes high-dimensional packet/flow/graph observations into a compact stochastic latent state.
2. **Transition/Dynamics Model:**
   $$\hat{z}_{t+1} = f_\theta(z_t, a_t)$$
   Simulates forward environment state transitions entirely in latent space without observing real ground truth.
3. **Measurement/Decoder Head:**
   $$\hat{o}_{t+k} = g_\psi(\hat{z}_{t+k})$$
   Reconstructs macroscopic network metrics (byte volume, connection counts, active host counts) for sanity verification.

---

### Requirement 7: K-Step Forward Simulation

#### Status
**Missing**

#### Existing Files and Functions Supporting It
- `src/forecasting/predict.py`: `ForecastingPredictor.predict()` and `predict_proba()`
- `src/data/forecasting_aggregator.py`: `ForecastingAggregator`

#### Codebase Evidence
The forecasting service is strictly locked to a single future window ($W_{t+1}$):
```python
# Line 18 in src/data/forecasting_aggregator.py
# Task: Predict whether an attack will occur in the next 60-second window (W_{t+1})
# based on features from current and previous windows (W_t, W_{t-1}, W_{t-2}).
```
In `src/forecasting/predict.py`:
```python
# Lines 80-87 in src/forecasting/predict.py
# Expects exactly 1 feature vector or 3 consecutive windows
# Returns prediction for ONLY the single immediate next window
```
There is no loop, recursion, or autoregressive mechanism to roll predictions forward into $t+2, t+3, \dots, t+K$.

#### Technical Gap & What Needs to Be Developed
- **Multi-Step Rollout Simulation Engine:** Implement an iterative rollout loop that executes $K$ simulated steps into the future:
  $$\hat{s}_{t+1} = f(\hat{s}_t) \implies \hat{s}_{t+2} = f(\hat{s}_{t+1}) \implies \dots \implies \hat{s}_{t+K} = f(\hat{s}_{t+K-1})$$
- **Simulation Control Parameters:** Allow operators to configure $K \in \{1, 3, 5, 10, 15\}$ (corresponding to 1 to 15 minutes ahead), computing horizon-dependent uncertainty bounds that naturally expand over time.

---

### Requirement 8: Future Attack Probability Prediction

#### Status
**Implemented**

#### Existing Files and Functions Supporting It
- `src/forecasting/predict.py`: `ForecastingPredictor.predict_proba()`
- `models/saved_models/forecasting/forecasting_model_metadata.json`: Verified threshold $\theta = 0.12$
- `src/forecasting/evaluate.py`: `evaluate_predictions()`

#### Codebase Evidence
The existing codebase computes future attack probability scores for the next window:
```python
# Lines 112-124 in src/forecasting/predict.py
probabilities = self.model.predict_proba(features_scaled)
attack_prob = probabilities[:, 1]
predictions = (attack_prob >= self.threshold).astype(int)
```
Evaluation on Friday test data confirms:
- At default $\theta = 0.50$: Recall = 17.06%, Precision = 44.90%, F1 = 24.74%
- At tuned threshold $\theta = 0.12$: Recall = 57.35%, Precision = 22.84%, F1 = 32.67%, FPR = 17.58%

#### Technical Gap & What Needs to Be Developed
1. **Multi-Horizon Probability Trajectory:** Rather than outputting a single scalar $P(A_{t+1})$, the system must generate a probability trajectory vector:
   $$\mathbf{P}_{\text{future}} = [P(A_{t+1}), P(A_{t+2}), \dots, P(A_{t+K})]$$
2. **Probability Calibration:** The Random Forest tree-vote fraction is currently uncalibrated. Applying Platt Scaling or Isotonic Regression on validation data will ensure true probabilistic interpretation.

---

### Requirement 9: MITRE ATT&CK Stage Prediction

#### Status
**Missing**

#### Existing Files and Functions Supporting It
- `models/saved_models/detection/detection_classes.json`: 15 raw CICIDS2017 detection classes.

#### Codebase Evidence
In `models/saved_models/detection/detection_classes.json`:
```json
[
  "BENIGN", "Bot", "DDoS", "DoS GoldenEye", "DoS Hulk",
  "DoS Slowhttptest", "DoS slowloris", "FTP-Patator", "Heartbleed",
  "Infiltration", "PortScan", "SSH-Patator", "Web Attack - Brute Force",
  "Web Attack - Sql Injection", "Web Attack - XSS"
]
```
The detection service recognizes specific malware and exploit signatures. However, the forecasting system does **not** map attacks to the MITRE ATT&CK Enterprise Matrix framework, nor does it project the attacker's stage in the cyber kill chain.

#### Technical Gap & What Needs to Be Developed
1. **MITRE Enterprise Taxonomy Mapping Layer:** Map detected flow classes to official MITRE ATT&CK Tactics:
   - `PortScan` $\rightarrow$ **Reconnaissance** (TA0043) / **Discovery** (TA0007)
   - `FTP-Patator`, `SSH-Patator`, `Web Attack - Brute Force` $\rightarrow$ **Credential Access** (TA0006)
   - `Web Attack - Sql Injection`, `Web Attack - XSS`, `Heartbleed` $\rightarrow$ **Initial Access** (TA0001) / **Execution** (TA0002)
   - `Bot`, `Infiltration` $\rightarrow$ **Command and Control** (TA0011) / **Lateral Movement** (TA0008)
   - `DDoS`, `DoS Hulk`, `DoS GoldenEye`, `DoS slowloris` $\rightarrow$ **Impact** (TA0040)
2. **Kill-Chain Stage Transition Predictor:** Train a transition model to forecast which MITRE stage the adversary will pivot to next, given observed initial tactics (e.g., from Reconnaissance to Initial Access to Lateral Movement).

---

### Requirement 10: Explainability

#### Status
**Missing**

#### Existing Files and Functions Supporting It
- `models/saved_models/forecasting/forecasting_model_metadata.json`: Feature importances recorded at train time.
- `src/forecasting/train.py`: Lines 110–120 (computes global Gini importances).

#### Codebase Evidence
In `models/saved_models/forecasting/forecasting_model_metadata.json`, global feature importances are saved statically:
```json
"feature_importances": {
  "flow_count": 0.0892,
  "total_bytes": 0.0741,
  "unique_dst_ips_delta_1": 0.0683,
  "total_fwd_pkts_lag1": 0.0612,
  ...
}
```
However, in `src/forecasting/predict.py` and `src/app/routes.py`, inference calls return only raw predictions and probability scores. No local per-instance feature attributions, SHAP values, or decision paths are computed or exposed via the API.

#### Technical Gap & What Needs to Be Developed
1. **SHAP (SHapley Additive exPlanations) Engine:**
   - Integrate `shap.TreeExplainer` for the tree-based models and `shap.KernelExplainer` / Integrated Gradients for latent neural transitions.
2. **Local Feature Attribution API:**
   - Extend `/api/forecast` response payload with `explanation` containing top positive and negative driving features:
     ```json
     "explanation": {
       "base_value": 0.12,
       "contributions": [
         {"feature": "unique_dst_ips_delta_1", "impact": "+0.28", "description": "Rapid surge in target destination IPs"},
         {"feature": "flow_count_lag1", "impact": "+0.15", "description": "Elevated traffic density in prior window"}
       ]
     }
     ```
3. **Dashboard Waterfall / Force Plot:** Render explainability charts directly on the frontend.

---

### Requirement 11: Logistic Regression Baseline Comparison

#### Status
**Implemented**

#### Existing Files and Functions Supporting It
- `src/forecasting/train.py`: Lines 90–104
- `models/saved_models/forecasting/logistic_regression_balanced.joblib`
- `models/saved_models/forecasting/forecasting_model_metadata.json`
- `docs/PHASE_8_2_5_FINAL_ACCURACY_REPORT.md`

#### Codebase Evidence
The training pipeline rigorously benchmarks linear baselines against non-linear models:
```python
# Lines 91-105 in src/forecasting/train.py
models = {
    'dummy_stratified': DummyClassifier(strategy='stratified', random_state=42),
    'logistic_regression_default': LogisticRegression(random_state=42, max_iter=1000),
    'logistic_regression_balanced': LogisticRegression(class_weight='balanced', random_state=42, max_iter=1000),
    'random_forest_default': RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42),
    'random_forest_balanced': RandomForestClassifier(n_estimators=100, max_depth=10, class_weight='balanced', random_state=42)
}
```
Results on Friday validation/test splits:
- `dummy_stratified`: Precision = 14.86%, Recall = 15.07%, F1 = 14.96%
- `logistic_regression_balanced`: Precision = 18.52%, Recall = 54.79%, F1 = 27.68%
- `random_forest_balanced`: Precision = 22.84%, Recall = 57.35%, F1 = 32.67% (at $\theta = 0.12$)

#### Technical Gap & What Needs to Be Developed
- The baseline is fully implemented and preserved.
- When new World Model and deep sequence architectures are trained, they must be benchmarked side-by-side against this existing `logistic_regression_balanced` model in standardized comparison tables.

---

### Requirement 12: Evaluation Using Precision, Recall, F1, and False-Positive Rate

#### Status
**Implemented**

#### Existing Files and Functions Supporting It
- `src/forecasting/evaluate.py`: `evaluate_predictions()`
- `docs/PHASE_8_2_5_FINAL_ACCURACY_REPORT.md`

#### Codebase Evidence
The evaluation suite in `src/forecasting/evaluate.py` calculates every required metric:
```python
# Lines 35-70 in src/forecasting/evaluate.py
tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
precision = precision_score(y_true, y_pred, zero_division=0)
recall = recall_score(y_true, y_pred, zero_division=0)
f1 = f1_score(y_true, y_pred, zero_division=0)
fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
roc_auc = roc_auc_score(y_true, y_prob)
pr_auc = average_precision_score(y_true, y_prob)
```

#### Technical Gap & What Needs to Be Developed
- **Multi-Step Horizon Evaluation:** Extend `evaluate_predictions()` to compute metric trajectories across rollout horizons $k \in \{1, 2, \dots, K\}$, plotting Precision@$k$, Recall@$k$, F1@$k$, and FPR@$k$ decay curves.
- **State Trajectory Divergence:** Add Mean Squared Error (MSE) and Cosine Similarity metrics between simulated latent states $\hat{s}_{t+k}$ and observed future states $s_{t+k}$.

---

### Requirement 13: Working Offline Dashboard and Reproducible Training Pipeline

#### Status
**Implemented**

#### Existing Files and Functions Supporting It
- `frontend/templates/base.html`, `index.html`, `detection.html`, `forecasting.html`, `history.html`, `alerts.html`
- `frontend/static/js/`, `frontend/static/css/`, `frontend/static/vendor/chart.js`
- `src/app/routes.py`, `src/app/alert_service.py`, `src/database/db.py`
- `src/forecasting/train.py`, `src/models/train_detection_rf.py`

#### Codebase Evidence
1. **Completely Offline:** All frontend dependencies (Chart.js, CSS styles, JavaScript libraries) are bundled locally inside `frontend/static/`. Zero external CDN or internet calls are made.
2. **Deterministic Pipelines:** Training scripts use fixed random seeds (`random_state=42`), standardized scikit-learn pipelines, and reproducible serializations (`.joblib`, `.json`).
3. **Database Audit & Alerting:** SQLite database stores detection sessions, forecasting logs, and system alerts with full referential integrity.

#### Technical Gap & What Needs to Be Developed
- Add dedicated UI modules to the dashboard for:
  - Drag-and-drop raw PCAP upload with packet-level inspection widgets.
  - Interactive $K$-step forward simulation control panel (horizon slider $K=1..15$).
  - Dynamic MITRE ATT&CK kill-chain progression matrix view.
  - Local SHAP explanation waterfall plot for forecasted threat windows.

---

## Proposed System Evolution Architecture

To satisfy SIH26153 while protecting all existing production functionality, we propose a modular **Triad World Model Architecture** that layers seamlessly onto the existing system.

```mermaid
flowchart TD
    subgraph INGESTION["1. Multi-Modal Ingestion Subsystem"]
        CSV["CSV Flow Logs (Existing)"]
        PCAP["Raw PCAP / PCAPNG (New)"]
        STREAM["Live Telemetry / NetFlow (New)"]
        PCAP_PARSE["Packet Parser & Stream Reassembler"]
        PCAP --> PCAP_PARSE
        STREAM --> PCAP_PARSE
    end

    subgraph FEATURES["2. Feature Extraction & State Encoding"]
        FLOW_EXT["70 Flow Features (Existing)"]
        PKT_EXT["Packet Headers & Payload Entropy (New)"]
        CSV --> FLOW_EXT
        PCAP_PARSE --> FLOW_EXT
        PCAP_PARSE --> PKT_EXT
        GRAPH_ENC["Network State Graph Encoder (New)\nNodes: IPs | Edges: Flows\ns_t = Enc(G_t, X_t)"]
        FLOW_EXT --> GRAPH_ENC
        PKT_EXT --> GRAPH_ENC
    end

    subgraph WORLD_MODEL["3. World Model & Simulation Core"]
        RSSM["Transition Dynamics Model (New)\nRecurrent State-Space / RSSM\nhat_s_t+1 = f(hat_s_t)"]
        ROLLOUT["K-Step Autoregressive Rollout Engine (New)\nSimulates t+1, t+2, ..., t+K"]
        GRAPH_ENC --> RSSM
        RSSM --> ROLLOUT
    end

    subgraph PREDICTION["4. Multi-Task Threat Prediction Heads"]
        RF_BASE["1-Step RF Forecaster (Existing Benchmark)\nThreshold theta=0.12"]
        MULTI_HORIZON["K-Step Probability Trajectory [P_1...P_K] (New)"]
        MITRE_HEAD["MITRE ATT&CK Kill-Chain Predictor (New)\nRecon -> Access -> Lateral -> Impact"]
        EXPLAIN["SHAP Explainability Engine (New)\nFeature Attribution Waterfall"]
        
        GRAPH_ENC --> RF_BASE
        ROLLOUT --> MULTI_HORIZON
        ROLLOUT --> MITRE_HEAD
        ROLLOUT --> EXPLAIN
    end

    subgraph INTERFACE["5. Storage & Offline Visual Interface"]
        SQLITE["SQLite Audit Database (Existing & Extended)"]
        DASHBOARD["Offline Dashboard (HTML5 / JS / Chart.js)"]
        SIM_UI["K-Step Rollout Canvas & MITRE Matrix"]
        
        RF_BASE --> SQLITE
        MULTI_HORIZON --> SQLITE
        MITRE_HEAD --> SQLITE
        EXPLAIN --> SQLITE
        SQLITE --> DASHBOARD
        DASHBOARD --> SIM_UI
    end
```

### Architectural Principles
1. **Backward Compatibility:** Existing endpoints (`/api/detect`, `/api/forecast`, `/api/metrics`) remain 100% operational. Existing tests will continue to pass without modification.
2. **Decoupled Simulation Engine:** The World Model runs as an autonomous state-space module that ingests state representations and produces synthetic future states without mutating the raw detection pipeline.
3. **Zero Payload Breach:** Even with packet-level extraction, raw payload strings are discarded immediately after entropy calculation, upholding the system's privacy-first design principle.

---

## Recommended Development Phases & Roadmap

```mermaid
gantt
    title SIH26153 Evolution Roadmap
    dateFormat  YYYY-MM-DD
    section Phase 1: Ingestion & Features
    PCAP Ingestion & Flow Assembly         :p1_1, 2026-12-01, 7d
    Packet-Level Feature Extractor         :p1_2, after p1_1, 5d
    section Phase 2: State Representation
    Network Graph State Builder            :p2_1, after p1_2, 7d
    Latent State Space Autoencoder         :p2_2, after p2_1, 6d
    section Phase 3: World Model Dynamics
    Recurrent State-Space Transition Model :p3_1, after p2_2, 8d
    K-Step Autoregressive Rollout Engine   :p3_2, after p3_1, 7d
    section Phase 4: MITRE & Explainability
    MITRE ATT&CK Stage Taxonomy Mapping    :p4_1, after p3_2, 5d
    SHAP Feature Attribution Service       :p4_2, after p4_1, 6d
    section Phase 5: Dashboard & Benchmarking
    Offline Simulation & MITRE Matrix UI   :p5_1, after p4_2, 7d
    Comprehensive Evaluation & LR Baseline :p5_2, after p5_1, 5d
```

### Phase Breakdown

#### Phase 1: Multi-Modal Ingestion & Packet Feature Engineering
- Implement `src/ingestion/pcap_parser.py` using lightweight packet parsing (`dpkt` / `scapy`).
- Implement in-memory flow reassembly tracking 5-tuples and computing 70 standard features.
- Implement `src/ingestion/packet_features.py` computing inter-packet IAT sequences and payload Shannon entropy.

#### Phase 2: Network State Graph & Latent Space Representation
- Build `src/representation/graph_builder.py` constructing time-sliced interaction graphs $G_t = (V_t, E_t)$ over 60s windows.
- Implement graph-embedding encoder to output unified state vector $s_t \in \mathbb{R}^{64}$.

#### Phase 3: World Model Dynamics & K-Step Rollout Engine
- Implement state-space transition network $q_\theta(s_{t+1} \mid s_t)$.
- Construct simulation runner `src/simulation/rollout.py` supporting $K \in \{1..15\}$ steps with forward state uncertainty estimation.

#### Phase 4: MITRE ATT&CK Taxonomy & Explainability Engine
- Map CICIDS2017 classes and flow characteristics to MITRE Enterprise Tactics.
- Train multi-output classifier on simulated latent states to output future MITRE stage probabilities.
- Integrate `shap` TreeExplainer and KernelExplainer into `src/explainability/explainer.py`.

#### Phase 5: Dashboard Visualization & Baseline Benchmarking
- Add new offline dashboard tabs:
  - **Attack Simulation Sandbox:** Interactive horizon slider $K$, displaying simulated traffic curves and forecasted attack probabilities.
  - **MITRE ATT&CK Matrix Navigator:** Highlighting projected adversary kill-chain stages.
  - **SHAP Explanation Cards:** Showing local feature contributions for forecasted windows.
- Execute formal benchmarks comparing World Model against `logistic_regression_balanced` and `random_forest_balanced`.

---

## Rigorous Testing and Verification Strategy

To maintain academic and industrial integrity, the evolved system will be validated across four rigorous test tiers:

```mermaid
flowchart LR
    T1["Tier 1: Unit & Ingestion Tests\n- PCAP parsing integrity\n- Zero payload leak check\n- 70-feature equivalence"] --> T2["Tier 2: State & Dynamics Tests\n- Latent state shape consistency\n- Simulation stability (no explosion)\n- Transition MSE bounds"]
    T2 --> T3["Tier 3: Evaluation & Benchmarks\n- Precision, Recall, F1, FPR at k=1..K\n- Logistic Regression comparison\n- MITRE stage multi-class F1"]
    T3 --> T4["Tier 4: System & UI Regression\n- 227 existing Python tests pass\n- 135 frontend tests pass\n- Zero broken routes"]
```

### 1. Ingestion & Feature Equivalence Tests
- Verify that feeding a PCAP file through `PcapIngestionService` produces statistical flow features identical (within $\epsilon < 10^{-4}$) to CICFlowMeter ground truth.
- Verify that raw packet payloads are zeroed out immediately post-entropy calculation.

### 2. State-Space Transition Fidelity Tests
- Measure Mean Squared Error (MSE) and Cosine Distance between unrolled state vector $\hat{s}_{t+k}$ and true observed state vector $s_{t+k}$ across validation trajectories.
- Verify simulation numerical stability: ensure variance does not diverge or collapse to zero as $K$ increases up to 15.

### 3. Forecasting Evaluation Harness
- Multi-horizon evaluation across all $K$ steps:
  - Precision@$k$, Recall@$k$, F1@$k$, False Positive Rate@$k$.
  - Precision-Recall AUC and ROC-AUC for each lookahead horizon.
- Benchmark verification: Formally assert that the World Model matches or outperforms the existing `logistic_regression_balanced` baseline on the Friday temporal test set.

### 4. Non-Regression Safeguard
- Run the full existing test suite:
  - 227 Python tests (`pytest tests/`)
  - 135 frontend tests (`npm test`)
- Ensure all legacy endpoints (`/api/detect`, `/api/forecast`, `/api/metrics`, `/api/history`) respond with identical JSON schemas.

---

## First Three Implementation Tasks

The following three implementation tasks are prioritized for immediate execution:

### Task 1: PCAP & Stream Ingestion Engine
- **Module:** `src/ingestion/pcap_parser.py`
- **Objective:** Enable ingestion of raw `.pcap` files without requiring external pre-processing tools.
- **Scope:**
  - Parse pcap headers and IP/TCP/UDP packets.
  - Reconstruct active network sessions based on standard 5-tuples.
  - Extract the 70 canonical numerical flow features.
  - Compute payload Shannon entropy per packet while ensuring zero persistent payload retention.
  - Expose API endpoint `POST /api/ingest/pcap`.

### Task 2: MITRE ATT&CK Taxonomy Mapping & Target Formatter
- **Module:** `src/mitre/taxonomy.py` and `src/mitre/mapper.py`
- **Objective:** Create a standardized bidirectional mapping between network attack signatures and MITRE ATT&CK Enterprise Tactics.
- **Scope:**
  - Define mapping dictionary linking CICIDS2017 classes to MITRE Tactics (TA0043, TA0001, TA0002, TA0006, TA0008, TA0011, TA0040).
  - Annotate temporal window datasets with sequential MITRE stage transitions.
  - Build helper methods to convert model predictions into MITRE tactic identifiers, techniques, and standardized descriptions.

### Task 3: Latent State Representation & Transition Baseline Benchmark Harness
- **Module:** `src/representation/state_encoder.py` and `src/world_model/baseline_bench.py`
- **Objective:** Formalize the network state representation and create an automated benchmark comparing the baseline Logistic Regression model against state-transition formulations.
- **Scope:**
  - Implement vector state aggregator combining macroscopic traffic metrics, entropy distributions, and active host connectivity.
  - Construct an automated benchmark script executing temporal splits on Friday network data.
  - Compute and output a comparative evaluation table measuring Precision, Recall, F1, FPR, ROC-AUC, and PR-AUC.

---

## Conclusion

The existing AI-Based Network Attack Forecasting System provides a robust, proven, and fully tested engineering foundation. By executing the phased evolution detailed in this gap analysis—introducing PCAP ingestion, packet entropy profiling, latent network state modeling, a true World Model with $K$-step forward rollout simulation, MITRE ATT&CK kill-chain mapping, and SHAP explainability—the project will completely fulfill every technical specification of Smart India Hackathon 2026 Problem Statement SIH26153.
