# Final Academic Presentation Guide & Technical Viva Notes

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Presentation Deck:** [`docs/presentation/AI_Network_Attack_Forecasting_Presentation.pptx`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/presentation/AI_Network_Attack_Forecasting_Presentation.pptx)  
**Deliverable Document:** `docs/presentation/SLIDE_CONTENT_AND_VIVA_NOTES.md`  
**Phase:** 8.4.3 — Academic PowerPoint Presentation & Defense Notes  
**Academic Target:** B.E. / B.Tech Capstone Project Defense, Technical Viva Voce, and Faculty Demonstration  

---

## 1. Foundational Viva Concepts & Key Distinctions

Before presenting individual slides, master these two foundational concepts that examiners will probe:

### 1.1 The Fundamental Divide: Attack Detection vs. Attack Forecasting

| Dimension | Flow Attack Detection | Temporal Attack Forecasting |
|:---|:---|:---|
| **Core Question** | *"Did this completed network flow contain an attack?"* | *"Will an attack manifest in the impending 60-second window?"* |
| **Temporal Horizon** | **Retrospective** (Post-Incident / Reactive) | **Prospective** (1-Minute Forward Lookahead / Proactive) |
| **Input Unit** | Single completed flow summary vector ($X \in \mathbb{R}^{70}$) | Chronological 60-second aggregated time window ($X \in \mathbb{R}^{29}$) |
| **Telemetry Basis** | Deep packet dispersion & inter-arrival stats | Macro-level temporal velocity, byte rates & TCP flag surges |
| **Target Variable** | Multi-class categorical (15 Classes: Benign + 14 attacks) | Binary lookahead indicator ($\hat{Y}_{t+1} \in \{0, 1\}$) |
| **Decision Rule** | Argmax multi-class voting ($\arg\max_c P(c \mid X)$) | Cost-sensitive validation threshold ($\theta = 0.12$) |
| **Primary Value** | Threat attribution, forensic analysis, signature containment | Early warning reaction time, automated rate-limit scaling |

---

### 1.2 Why is Detection Accuracy (99.79%) So Much Higher Than Forecasting Performance (57.68% Acc, 57.35% Recall)?

This is the most critical question in an academic project viva. When asked, provide this scientifically candid three-part explanation:

1. **Information Granularity & Direction of Time:**
   - **Detection is retrospective:** The model inspects flow summaries *after* all packets have finished arriving. It has access to exact completed statistics: total forward/backward bytes, packet size variances, and TCP termination flags. Classifying an already-observed, finished event is inherently easier.
   - **Forecasting is prospective:** The model must predict whether an attack will begin *in the next 60 seconds* ($W_{t+1}$) using only historical trends ($W_t, W_{t-1}, W_{t-2}$) without packet payload content. Predicting the future from time series telemetry alone is intrinsically harder.

2. **The Risk of Correlated-Flow Leakage in Detection:**
   - In benchmark datasets like CICIDS2017, attacks were generated using automated tools (e.g., DoS Hulk, PortScan scripts) that fired thousands of packets within short 10-to-20-minute bursts.
   - When a dataset is partitioned using standard **random flow-level splitting** (`train_test_split`), flows from the exact same attack burst (sharing identical source subnets, destination ports, and inter-packet timing patterns) end up in both the training set and the test set.
   - The Random Forest model can achieve 99.79% accuracy by partially memorizing session-specific artifacts and subnets. **Random flow-level splitting creates a risk of correlated-flow leakage, which may produce optimistic estimates of generalization to unseen network traffic.**

3. **Strict Chronological Evaluation in Forecasting:**
   - In attack forecasting, random flow shuffling is strictly prohibited. The dataset was partitioned by entire days:
     - **Monday–Wednesday:** Training (1,466 windows)
     - **Thursday:** Validation threshold selection (480 windows)
     - **Friday:** Final holdout test set (475 windows: 211 attack, 264 benign)
   - Because the test data was recorded on a completely different day with different attack types (Botnet, PortScan, DDoS), there was zero temporal leakage. The 57.68% accuracy and 57.35% recall represent true out-of-sample temporal generalization.

---

## 2. Slide-by-Slide Presentation Guide & Viva Question Bank

---

### Slide 1: Title Slide
- **Category:** Academic Capstone Mini-Project Presentation
- **Title:** AI-Based Network Attack Forecasting from Network Traffic Data
- **Subtitle:** A Decoupled Platform Combining Retrospective Flow Classification with Prospective Lookahead Forecasting
- **Visual Design:** Dark navy background panel with cyan border, 3 structured metadata cards for Student Authors, Guide, and Institutional Info.

#### Oral Presentation Script (60 seconds)
> *"Respected external examiner, internal guide, and faculty members, good morning. Today, we present our capstone project titled 'AI-Based Network Attack Forecasting from Network Traffic Data'. In modern enterprise security, the primary limitation of conventional Intrusion Detection Systems is that they operate retrospectively—alerting administrators only after an attack has concluded. Our project designs, implements, and evaluates a decoupled machine learning platform that combines retrospective flow classification across 15 attack classes with a prospective 1-minute temporal lookahead forecasting engine, backed by a resilient SQLite database and a full-stack Security Operations Center web dashboard."*

#### Likely Viva Questions & Model Answers
- **Q1: What does "decoupled platform" mean in your project title?**  
  *Answer:* Decoupled means the Detection subsystem and Forecasting subsystem are architecturally and mathematically independent. Detection operates on individual flow vectors (70 features) to categorize completed attacks post-incident. Forecasting operates on 60-second aggregated temporal blocks (29 features) to predict future attack onset. Upgrading, retraining, or modifying one subsystem has zero impact on the other.
- **Q2: Why did you choose network traffic data (flow records) instead of inspecting packet payloads directly?**  
  *Answer:* Modern network traffic is overwhelmingly encrypted (HTTPS, TLS 1.3, SSH), making deep packet inspection (DPI) computationally expensive and legally invasive. Statistical flow records (extracted via NetFlow, IPFIX, or CICFlowMeter) summarize traffic behavior through packet counts, byte volumes, and TCP control flags, allowing high-speed machine learning inference without decrypting sensitive payloads.

---

### Slide 2: Introduction & Motivation
- **Category:** Introduction & Motivation
- **Title:** The Cybersecurity Challenge: From Reactive Detection to Forecasting
- **Subtitle:** Understanding the critical operational divide between post-incident analysis and early-warning lookahead
- **Visual Design:** 3 vertical cards detailing (1) Modern Threat Landscape, (2) Why Detection Matters, and (3) Why Forecasting is Vital.

#### Oral Presentation Script (60 seconds)
> *"Enterprise perimeters face millions of automated network transactions every minute. Traditional Network Intrusion Detection Systems—such as Snort, Suricata, or flow-based classifiers—are essential for forensic attribution and identifying exact attack signatures. However, they suffer from a fundamental defensive lag: by the time an alert fires, connection buffers may already be saturated, or data exfiltration may have already begun. Attack forecasting transforms intrusion defense from a reactive posture into an early-warning proactive posture by predicting whether an attack will materialize in the next 60 seconds."*

#### Likely Viva Questions & Model Answers
- **Q1: Can forecasting replace intrusion detection entirely?**  
  *Answer:* No. Forecasting and detection serve complementary roles. Forecasting provides an early-warning lookahead to dynamically adjust firewall rate limits or alert standby engineers. Detection is still required once flows conclude to perform forensic attribution, verify whether an intrusion succeeded, and log threat signatures.
- **Q2: What is the typical reaction time gained by a 60-second forecasting window?**  
  *Answer:* Sixty seconds provides sufficient time for automated software-defined networking (SDN) controllers to pre-allocate bandwidth, invoke upstream scrubbing centers (e.g., Cloudflare or AWS Shield for DDoS), or rate-limit suspicious IP ranges before the full attack volume saturates the perimeter.

---

### Slide 3: Problem Statement
- **Category:** Problem Statement
- **Title:** Structural Limitations of Conventional Intrusion Detection
- **Subtitle:** Why high retrospective classification accuracy does not prevent modern high-speed perimeter saturation
- **Visual Design:** Two contrasting cards (The Reactive Security Dilemma vs The Temporal Forecasting Challenge) and a full-width cyan-accented core engineering objective.

#### Oral Presentation Script (60 seconds)
> *"Our problem statement addresses three structural vulnerabilities in existing systems. First, post-facto flow inspection: tools like CICFlowMeter extract statistics only when a flow finishes; for volumetric DoS attacks, edge firewalls can be overwhelmed in less than 30 seconds. Second, severe class imbalance: normal network traffic accounts for over 90% of observed windows, rendering standard default decision boundaries ineffective. Third, temporal discontinuity: previous academic attempts tried to predict future attacks using single-flow metrics, violating basic time-series principles. Our project formulates forecasting as a true autoregressive multivariate time-series problem over 60-second continuous windows."*

#### Likely Viva Questions & Model Answers
- **Q1: Why does severe class imbalance break standard machine learning classifiers?**  
  *Answer:* When normal traffic constitutes 90% or more of the dataset, a naive model can achieve 90% accuracy simply by predicting 'Normal' 100% of the time, while completely missing all actual attacks. In our forecasting dataset, using the standard threshold of $\theta = 0.50$ caught only 17.06% of attack windows.
- **Q2: How does the system handle flows that last longer than 60 seconds?**  
  *Answer:* In our temporal aggregator (`ForecastingAggregator`), flows are assigned to 60-second window buckets based on their initiation timestamp. Long-running flows contribute their forward/backward packet counts and duration to that initiating epoch window.

---

### Slide 4: Project Goals & Scope
- **Category:** Project Goals & Scope
- **Title:** Primary Research and Engineering Objectives
- **Subtitle:** Five foundational deliverables defining the scope and implementation of the platform
- **Visual Design:** 4 distinct pillar cards: (1) Attack Detection, (2) Attack Forecasting, (3) Threshold Tuning, (4) Resilient Platform.

#### Oral Presentation Script (60 seconds)
> *"Our project was structured around five core engineering objectives. First, feature engineering: selecting 70 generalizable flow attributes for detection and 29 lag attributes for forecasting. Second, multi-class flow detection: training a balanced 100-tree Random Forest to identify 15 distinct classes. Third, temporal forecasting: aggregating traffic into 60-second windows and evaluating a Balanced Random Forest for 1-minute lookahead. Fourth, empirical threshold tuning: optimizing the decision boundary on validation data to maximize threat recall. And fifth, building a resilient, full-stack platform backed by a hardened SQLite database with Write-Ahead Logging and dual cascade triggers."*

#### Likely Viva Questions & Model Answers
- **Q1: Why did you choose 60 seconds as the window length instead of 1 second or 5 minutes?**  
  *Answer:* Sixty seconds provides an optimal engineering trade-off. A 1-second window suffers from extreme sparsity (many empty buckets with zero packets), while a 5-minute window delays alerts too long to be actionable for early-warning defense. Sixty seconds provides sufficient packet statistical density while still giving security teams actionable reaction time.
- **Q2: What is the significance of the 70 features in detection?**  
  *Answer:* The raw CICFlowMeter extract has 83 features. We systematically excluded 13 non-generalizable network identifiers (such as Source IP, Destination IP, Flow ID, and Timestamps) so the model learns behavioral traffic patterns rather than memorizing specific IP addresses.

---

### Slide 5: Existing vs Proposed System
- **Category:** Comparative Analysis
- **Title:** Architectural Comparison: Existing vs. Proposed System
- **Subtitle:** How the decoupled forecasting architecture solves key vulnerabilities of standard intrusion platforms
- **Visual Design:** High-contrast 6-row comparison table comparing Existing Systems (highlighted in coral/red) vs Our Proposed Platform (highlighted in teal/green).

#### Oral Presentation Script (60 seconds)
> *"Slide 5 summarizes the key differences between conventional intrusion platforms and our proposed decoupled system. While existing platforms are retrospective only, monolithic, and use fixed 0.50 thresholds, our platform decouples detection from forecasting, uses an empirically selected threshold of $\theta = 0.12$, and hardens database persistence with SQLite Write-Ahead Logging and dual cascade deletion triggers. Most importantly, we maintain rigorous scientific candor by explicitly recognizing our tree-vote scores as uncalibrated ensemble fractions rather than claiming calibrated Bayesian probabilities."*

#### Likely Viva Questions & Model Answers
- **Q1: Why does a standard SQLite database fail under concurrent web traffic?**  
  *Answer:* In standard rollback journal mode, SQLite locks the entire database file during write transactions, causing incoming concurrent read or write queries to crash with `sqlite3.OperationalError: database is locked`. We solved this by enabling Write-Ahead Logging (`PRAGMA journal_mode = WAL`) and setting a 5,000 ms busy timeout (`PRAGMA busy_timeout = 5000`).
- **Q2: What is an orphaned alert record, and how does your system prevent it?**  
  *Answer:* In relational databases, if a user deletes a parent history session, any alerts linked to that session in `system_alerts` would remain behind unreferenced (orphaned). Because `system_alerts` holds alerts from both detection and forecasting, standard foreign keys cannot cleanly bind to two tables. We resolved this by installing two dedicated SQLite `AFTER DELETE` triggers that automatically purge matching alert records upon session deletion.

---

### Slide 6: System Architecture
- **Category:** System Design & Architecture
- **Title:** Six-Tier Enterprise Software Architecture
- **Subtitle:** Decoupled, modular design ensuring sub-millisecond inference and relational integrity
- **Visual Design:** 6 stacked horizontal cards detailing Tier 1 (Presentation), Tier 2 (Application/API), Tier 3 (Services), Tier 4 (ML Engines), Tier 5 (SQLite Storage), and Tier 6 (Verification/Reports).

#### Oral Presentation Script (75 seconds)
> *"Our system is organized into a six-tier enterprise architecture. Tier 1 is the client presentation tier, built with responsive HTML5, dark-themed CSS, Chart.js visualizations, and client-side XSS sanitization. Tier 2 is the Flask application factory, exposing 6 web views and 18 strictly validated REST API routes protected by a security metaclass. Tier 3 contains our thread-safe singleton services, ensuring models remain loaded in RAM for sub-millisecond inference. Tier 4 houses our decoupled Scikit-Learn models and frozen median imputers. Tier 5 is the hardened SQLite relational database. And Tier 6 encapsulates our automated test suites and immutable evaluation reports, validated by 352 passing tests."*

#### Likely Viva Questions & Model Answers
- **Q1: What is the Flask Application Factory pattern, and why did you use it?**  
  *Answer:* Instead of creating a global application instance, `create_app()` dynamically constructs and configures the Flask application on demand. This allows test suites to spin up isolated in-memory testing instances (`TestingConfig`) while production runs under strict security rules (`ProductionConfig`), preventing test contamination and race conditions.
- **Q2: Why use Singleton services for the machine learning models?**  
  *Answer:* The detection Random Forest model is approximately 75.3 MB on disk. Loading a 75 MB pickle file on every HTTP request would introduce a 500-millisecond latency penalty. By wrapping the model in an in-memory Singleton (`DetectionService`), the weights are loaded once at startup, allowing subsequent inference requests to complete in under 5 milliseconds.

---

### Slide 7: Dataset and Preprocessing
- **Category:** Data Engineering & Provenance
- **Title:** CICIDS2017 Benchmark Dataset & Preprocessing Pipelines
- **Subtitle:** Rigorous cleaning, sanitization, and decoupled data partitioning strategies
- **Visual Design:** Two comprehensive cards: Left card details Dataset Provenance & Cleaning; Right card details the Decoupled Partitioning Strategy.

#### Oral Presentation Script (75 seconds)
> *"We trained and evaluated our models on the benchmark CICIDS2017 dataset, collected over 5 days by the Canadian Institute for Cybersecurity at the University of New Brunswick. Raw flow extracts suffered from irregular header whitespaces and division-by-zero infinities resulting from zero flow durations; we cleaned headers using regex and converted infinities to IEEE 754 NaN values, which were subsequently filled using a canonical SimpleImputer fitted strictly on training data. For detection, we applied an 80/20 stratified split. For forecasting, random shuffling was strictly prohibited; we split strictly by days—Monday through Wednesday for training, Thursday for validation threshold selection, and Friday as an untouched holdout test set."*

#### Likely Viva Questions & Model Answers
- **Q1: Why must the SimpleImputer be fitted only on the training set?**  
  *Answer:* Fitting an imputer or scaler on the entire dataset before splitting causes **data leakage**. The model would indirectly learn the median and distribution of the holdout test set, resulting in artificially inflated test metrics that fail to generalize to real-world data.
- **Q2: What is the difference between stratified splitting and chronological splitting?**  
  *Answer:* Stratified splitting randomly partitions samples while ensuring every class appears in identical proportions in both train and test splits (ideal for independent flow records). Chronological splitting maintains the natural order of time without any shuffling (mandatory for time-series forecasting, where future data must never leak into the past).

---

### Slide 8: Attack Detection Methodology
- **Category:** Machine Learning: Flow Detection
- **Title:** Flow Attack Detection Pipeline (70 Features, 15 Classes)
- **Subtitle:** Multi-class Random Forest classifier for high-fidelity retrospective traffic categorization
- **Visual Design:** Left card details the Model Configuration and 70 Features; Right card details the 15-Class Target Taxonomy and Argmax Inference Rule.

#### Oral Presentation Script (60 seconds)
> *"Our flow detection engine is a Random Forest classifier consisting of 100 de-correlated decision trees with balanced class weights and a maximum depth of 25. It ingests 70 statistical metrics capturing packet length dispersion, inter-arrival times, TCP control flags, and active/idle state durations. It outputs classification across 15 distinct categories: Benign traffic plus 14 attack signatures including DoS Hulk, DDoS, PortScan, and Botnet activity. The predicted class is determined by an argmax vote across the forest. We explicitly note that these decision scores represent empirical tree-vote fractions rather than calibrated posterior probabilities."*

#### Likely Viva Questions & Model Answers
- **Q1: How does a Random Forest handle class imbalance internally?**  
  *Answer:* By configuring `class_weight='balanced'`, the algorithm automatically adjusts weights inversely proportional to class frequencies:
  $$w_c = \frac{N}{C \cdot N_c}$$
  This penalizes misclassifications on rare attack classes (such as Heartbleed or Infiltration) much more heavily than misclassifications on dominant Benign flows.
- **Q2: Why did you set `max_depth=25` instead of leaving trees unconstrained?**  
  *Answer:* Unconstrained decision trees grow until every leaf is pure, which causes severe overfitting to training noise and bloats model file size. Restricting `max_depth=25` bounds tree complexity, prevents memorization of noisy outliers, and reduces memory consumption to ~75 MB.

---

### Slide 9: Attack Forecasting Methodology
- **Category:** Machine Learning: Attack Forecasting
- **Title:** Temporal Attack Forecasting Pipeline (60s Windows, 29 Features)
- **Subtitle:** Autoregressive lookahead engine forecasting attack onset 60 seconds prior to manifestation
- **Visual Design:** Left card details 60s Windowing & 29 Features; Right card details the 3-Consecutive-Window Requirement, Balanced RF, and Threshold Selection.

#### Oral Presentation Script (75 seconds)
> *"Our forecasting pipeline treats network traffic as a continuous multivariate time-series. The engine parses 13 base telemetry fields and aggregates continuous flows into 60-second non-overlapping windows ($W_t$). From these, it constructs 29 sequential features: 14 current window metrics, 8 Lag-1 metrics from 60 seconds prior, 4 Lag-2 metrics from 120 seconds prior, and 3 first-order velocity deltas capturing sudden surges in packet rates, flow volumes, and destination ports. Because features depend on $W_{t-1}$ and $W_{t-2}$, a continuous sequence of at least three 60-second windows is mathematically required before the first forecast can be emitted. Using a Balanced Random Forest operating at $\theta = 0.12$, the system forecasts whether an attack will occur in the impending window $W_{t+1}$."*

#### Likely Viva Questions & Model Answers
- **Q1: What is a first-order velocity delta ($\Delta_1$), and why is it useful?**  
  *Answer:* A velocity delta is the difference between the current window and the previous window: $\Delta_1 = W_t - W_{t-1}$. In cybersecurity, sudden positive spikes in packet rate ($\Delta_{\text{rate}}$) or distinct destination ports ($\Delta_{\text{ports}}$) strongly indicate the start of automated attacks like SYN floods or multi-threaded port scans.
- **Q2: Does your forecasting engine inspect live network packets from a physical network interface?**  
  *Answer:* No. The engine processes pre-extracted statistical network flow summaries in CSV format (e.g., from CICFlowMeter or Zeek). It does not perform promiscuous NIC packet sniffing or socket-level interception. This is a deliberate architectural scope boundary.

---

### Slide 10: Full-Stack Application Implementation
- **Category:** Full-Stack Implementation
- **Title:** Enterprise SOC Dashboard & Application Interface
- **Subtitle:** Modular presentation tier built with Flask, responsive CSS, and Chart.js telemetry charts
- **Visual Design:** 5 structured feature cards detailing the Overview Dashboard (`/`), Detection Console (`/detection`), Forecasting Console (`/predict`), Audit History (`/history`), and Security Alerts (`/alerts`).

#### Oral Presentation Script (60 seconds)
> *"To make our machine learning models accessible to security analysts, we developed a complete web application. The Overview Dashboard provides real-time operational KPI summaries, threat doughnut charts, and forecasting timelines. The Detection page allows analysts to inspect individual flows or upload batch JSON payloads. The Forecasting page features an asynchronous 128 MiB CSV upload pipeline with countdown timers and threat horizon badges. The History console provides searchable, paginated audit tables with drill-down modals. And the Alerts console centralizes security alerts with multi-dimensional filtering by status, severity, and subsystem."*

#### Likely Viva Questions & Model Answers
- **Q1: How does the application protect against Cross-Site Scripting (XSS)?**  
  *Answer:* All dynamic data received from user inputs or database rows is sanitized through a dedicated `escapeHTML()` JavaScript utility before being inserted into the DOM. This converts potentially malicious characters (`<`, `>`, `&`, `"`, `'`) into safe HTML character entities.
- **Q2: What is the maximum file upload size supported, and how is it enforced?**  
  *Answer:* The application enforces `MAX_CONTENT_LENGTH = 134,217,728` bytes (exactly 128 MiB) at the Flask configuration level. Uploaded files are streamed to temporary storage, sanitized using `secure_filename()`, processed, and automatically deleted in `finally:` blocks.

---

### Slide 11: Experimental Results
- **Category:** Evaluation & Empirical Metrics
- **Title:** Experimental Evaluation on Benchmark Holdout Test Data
- **Subtitle:** Verified quantitative metrics on untouched holdout partitions across both machine learning engines
- **Visual Design:** 4 prominent stat callout boxes (99.79% Acc, 0.8886 Macro-F1, 57.35% Recall, 0.5463 F1) alongside two comprehensive evaluation breakdown cards.

#### Oral Presentation Script (75 seconds)
> *"Slide 11 presents our verified empirical evaluation metrics on untouched holdout partitions. On the flow detection holdout test set of 504,194 samples, our 70-feature Random Forest achieves 99.79% overall accuracy and a macro-averaged F1-score of 0.8886, with weighted F1 reaching 0.9981. On the independent Friday forecasting test set of 475 windows, our Balanced Random Forest operating at $\theta = 0.12$ achieves 57.68% overall accuracy, 57.35% attack recall, 52.16% precision, and an F1-score of 0.5463. Operating at $\theta = 0.12$ successfully captured 121 out of 211 attack windows, whereas the default threshold of 0.50 captured only 36 windows (17.06% recall)."*

#### Likely Viva Questions & Model Answers
- **Q1: What is the difference between Macro-averaged F1 and Weighted-averaged F1?**  
  *Answer:* Macro-averaged F1 calculates the unweighted arithmetic mean of F1-scores across all 15 classes, treating rare classes (like Heartbleed with 2 samples) equally with dominant classes (like Benign with 419,000 samples). Weighted F1 weights each class score by its sample support, reflecting overall volume performance.
- **Q2: What does an Area Under ROC (ROC-AUC) of 0.6080 indicate?**  
  *Answer:* ROC-AUC measures the classifier's ability to discriminate between attack windows and benign windows across all possible threshold values (from 0.0 to 1.0). A score of 0.6080 indicates positive discriminative capability significantly above random guessing (0.50), reflecting the realistic difficulty of 1-minute lookahead forecasting on out-of-sample network traffic.

---

### Slide 12: Database and Alert System
- **Category:** Persistence & Alert Pipeline
- **Title:** Database Architecture, Concurrency & Alert Lifecycle
- **Subtitle:** Relational integrity controls, dual SQLite AFTER DELETE triggers, and anti-flooding consolidation
- **Visual Design:** Left card details the Hardened SQLite Architecture (WAL mode, busy timeout, master-child tables); Right card details Dual Cascade Triggers and the Alert Lifecycle.

#### Oral Presentation Script (60 seconds)
> *"Our persistence layer is an embedded SQLite database hardened for concurrent web operations using Write-Ahead Logging and a 5,000 ms busy timeout. The schema cleanly separates master sessions from child threat records and window records using foreign keys with `ON DELETE CASCADE`. To solve the challenge of orphaned alerts without foreign key conflicts across two master tables, we implemented dual SQLite `AFTER DELETE` triggers (`trg_cascade_delete_detection_alerts` and `trg_cascade_delete_forecasting_alerts`). Furthermore, our `AlertService` implements SHA-256 session deduplication and consolidates adjacent positive forecast windows into a single sustained episode alert to prevent alert flooding."*

#### Likely Viva Questions & Model Answers
- **Q1: Why was Write-Ahead Logging (WAL) chosen over traditional rollback journals?**  
  *Answer:* In standard journal mode, readers block writers and writers block readers. In WAL mode, changes are written sequentially to a separate `-wal` file. Readers read the main database snapshot without locking, allowing concurrent background dashboard reads while bulk CSV ingestion writes are committing.
- **Q2: How does the system prevent alert flooding during prolonged attacks?**  
  *Answer:* When a sustained attack occurs across multiple consecutive minutes, generating an alert every 60 seconds would overwhelm security analysts. The `AlertService` checks chronological continuity between positive windows: isolated windows emit a `WARNING`, while two or more adjacent continuous windows are consolidated into a single `CRITICAL` alert (`FORECAST_SUSTAINED_EPISODE`) recording the full start time, end time, and peak decision score.

---

### Slide 13: Limitations and Challenges
- **Category:** Scientific Candor & Limitations
- **Title:** Engineering Limitations and Technical Challenges
- **Subtitle:** Honest disclosure of model boundaries, dataset constraints, and operational assumptions
- **Visual Design:** 5 structured challenge cards with red/coral warning borders highlighting (1) Modest Forecasting Accuracy, (2) Correlated-Flow Leakage Risk, (3) Uncalibrated Tree Votes, (4) Batch Ingestion Scope, and (5) Decision Support Scope.

#### Oral Presentation Script (75 seconds)
> *"In accordance with sound scientific methodology, Slide 13 presents our project's operational limitations. First, modest forecasting performance: 57.35% recall and 52.16% precision demonstrate that predicting future attacks from statistical flows without payload data is difficult. Second, correlated-flow leakage risk: random flow-level splitting exposes detection evaluation to session-correlated packet bursts, which may produce optimistic estimates of generalization on the 99.79% accuracy. Third, uncalibrated scores: our Random Forest outputs are empirical tree-vote fractions, not true Bayesian probabilities. Fourth, batch flow ingestion: the system does not sniff live packets from physical NICs. And fifth, decision support: our platform is an experimental analyst aid and must not actuate automated firewall drops without human verification."*

#### Likely Viva Questions & Model Answers
- **Q1: Why should this system NOT be connected directly to an automated firewall drop script?**  
  *Answer:* At a precision of 52.16%, approximately 48% of positive lookahead forecasts are false alarms (benign windows predicted as attacks). Connecting the system directly to an automated firewall drop rule would block legitimate traffic and cause a self-inflicted denial-of-service. It must remain a decision-support tool for human SOC analysts.
- **Q2: Why did you candidly disclose the correlated-flow leakage risk rather than simply presenting 99.79% as flawless accuracy?**  
  *Answer:* In engineering research, presenting 99.79% accuracy without examining the sampling methodology is scientifically flawed. Acknowledging that random flow-level splitting allows packets from the same session into both splits shows technical depth, academic maturity, and honest scientific rigor.

---

### Slide 14: Future Enhancements
- **Category:** Future Research Scope
- **Title:** Proposed Future Enhancements & Research Directions
- **Subtitle:** Roadmap for scaling the experimental prototype into an enterprise-grade intrusion platform
- **Visual Design:** 5 green-accented roadmap cards detailing (1) Cross-Network Benchmarking, (2) Probability Calibration, (3) Deep Sequential Models, (4) Live Packet Taps, and (5) Distributed Storage.

#### Oral Presentation Script (60 seconds)
> *"Looking forward, we propose five key research directions to transition our prototype into an enterprise platform. First, cross-network benchmarking: evaluating detection models across independent physical network datasets like UNSW-NB15 to measure true generalization without flow leakage. Second, probability calibration: using Platt scaling or isotonic regression to transform tree votes into true Bayesian probabilities. Third, deep learning: implementing Long Short-Term Memory (LSTM) or Temporal Convolutional Networks (TCN) to learn higher-order sequential dependencies across windows. Fourth, integrating live flow extractors like Zeek or Suricata. And fifth, migrating SQLite to distributed time-series databases like TimescaleDB for multi-node deployments."*

#### Likely Viva Questions & Model Answers
- **Q1: How would Platt scaling improve the forecasting model?**  
  *Answer:* Platt scaling fits a logistic regression model over the raw Random Forest decision scores:
  $$P(Y=1 \mid S) = \frac{1}{1 + \exp(A \cdot S + B)}$$
  This maps raw tree-vote fractions into calibrated posterior probabilities where a score of 0.70 genuinely corresponds to a 70% empirical probability of an attack.
- **Q2: Why might an LSTM perform better than Random Forest for forecasting?**  
  *Answer:* Random Forest evaluates fixed, engineered lag features ($W_t, W_{t-1}, W_{t-2}$) as flat vectors. An LSTM maintains an internal hidden state vector over time, allowing it to remember subtle, long-range sequential trends across dozens of preceding minutes that manual lag features cannot capture.

---

### Slide 15: Conclusion & Summary
- **Category:** Conclusion & Summary
- **Title:** Project Summary and Academic Contribution
- **Subtitle:** Key engineering milestones achieved, verified deliverables, and concluding defense summary
- **Visual Design:** Two comprehensive summary cards: Left card recaps Implemented Work; Right card highlights Academic Contributions and invites Questions & Viva Discussion.

#### Oral Presentation Script (60 seconds)
> *"In conclusion, this project has designed, implemented, and verified an end-to-end cybersecurity platform that bridges the critical operational gap between reactive intrusion detection and proactive attack forecasting. We successfully decoupled 70-feature flow detection (achieving 99.79% accuracy across 15 classes) from 29-feature temporal forecasting (achieving 57.35% early-warning recall at $\theta = 0.12$). Supported by a hardened SQLite persistence layer with zero orphaned records, a full-stack web dashboard, and 352 passing unit tests, our project provides an academically defensible, reproducible foundation for proactive network defense. Thank you for your time and evaluation. We now welcome your questions."*

#### Likely Viva Questions & Model Answers
- **Q1: What is the single most important academic contribution of your mini-project?**  
  *Answer:* Proving that statistical network flow telemetry—without needing packet payload decryption—can be formulated as an autoregressive time series to forecast attack activity 60 seconds into the future, while establishing a decoupled, trigger-backed database architecture that eliminates orphaned alerts.
- **Q2: If you had two more months to work on this project, what would be your top priority?**  
  *Answer:* Our top priority would be connecting the 60-second temporal aggregator to a live asynchronous Zeek packet tap on a physical campus network and implementing Platt scaling to calibrate the output decision scores.

---

## 3. Technical Metrics & Formula Reference Card

Keep this quick reference card handy during your oral defense:

```
========================================================================================
AI NETWORK ATTACK FORECASTING — QUICK VIVA REFERENCE CARD
========================================================================================
1. DETECTION ENGINE METRICS:
   - Architecture:        RandomForestClassifier (100 Trees, max_depth=25, class_weight='balanced')
   - Features:            70 Numerical Flow Attributes (Excluded: IPs, Ports, Timestamps)
   - Classes:             15 Classes (BENIGN + 14 Attack Signatures)
   - Holdout Test Size:   504,194 Samples (20% Stratified Split)
   - Overall Accuracy:    99.79%
   - Macro-Averaged F1:   0.8886 (Unweighted mean across all 15 classes)
   - Weighted F1:         0.9981 (Weighted by class support prevalence)
   - Macro Precision:     89.88% | Macro Recall: 90.80%
   - Score Formulation:   P(c | X) = (1/100) * Σ I(Tree_b(X) = c) [Uncalibrated tree vote]

2. FORECASTING ENGINE METRICS:
   - Architecture:        BalancedRandomForestClassifier (100 Trees, Gini Criterion)
   - Windowing:           60-Second Non-Overlapping Chronological Epochs (W_t)
   - Features:            29 Temporal Attributes (14 Base W_t, 8 Lag-1, 4 Lag-2, 3 Deltas)
   - Constraint:          Strict Consecutive Rule (Minimum 3 continuous windows required)
   - Partitions:          Mon–Wed Train (1,466) | Thu Val (480) | Fri Test (475 windows)
   - Decision Score:      S(X_t) = (1/100) * Σ I(Tree_b(X_t) = 1) ∈ [0.0, 1.0]
   - Selected Threshold:  θ = 0.12 (Optimized on Thursday validation data)
   - Test Accuracy:       57.68%
   - Attack Recall:       57.35% (121 / 211 attack windows captured; vs 17.06% at θ = 0.50)
   - Precision:           52.16% (True Positives / Predicted Attacks)
   - F1-Score:            0.5463 | Macro F1-Score: 0.5749
   - ROC-AUC / PR-AUC:    0.6080 / 0.6461
   - Confusion Matrix:    TP = 121, FP = 111, TN = 153, FN = 90

3. DATABASE & PERSISTENCE CONTROLS:
   - SQLite Pragmas:      PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;
   - Foreign Keys:        detection_threat_records & forecasting_window_records (ON DELETE CASCADE)
   - Dual Triggers:       trg_cascade_delete_detection_alerts & trg_cascade_delete_forecasting_alerts
   - Alert Deduplication: Session-anchored SHA-256 fingerprinting
   - Anti-Flooding:       Sustained episode consolidation (2+ windows -> 1 CRITICAL alert)

4. APPLICATION INVENTORY:
   - Web Navigation:      6 HTML Routes (/, /detection, /predict, /history, /alerts, /about)
   - REST API Endpoints:  18 Unique Route Rules on api_bp (6 Core, 7 History, 5 Alerts)
   - Test Verification:   221 Python Unit Tests Passing | 131 JS Tests Passing | 20/20 SHA-256 Verified
========================================================================================
```
