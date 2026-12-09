# Phase 1 Implementation Plan: Offline PCAP Ingestion & Packet-Level Feature Extraction
## AI-Based Network Attack Forecasting System
### Smart India Hackathon 2026 — Problem Statement SIH26153

---

## 1. Executive Summary & Purpose

This document provides a comprehensive, technically verified implementation plan for **Phase 1: Offline PCAP Ingestion and Packet-Level Feature Extraction** of the system evolution roadmap defined in [`docs/production/SIH26153_GAP_ANALYSIS.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/production/SIH26153_GAP_ANALYSIS.md).

### Current System Baseline
The current production system has:
- A 15-class Random Forest detection model trained on 70 flow-level statistical features (`models/saved_models/detection/detection_features.json`), wrapped by `DetectionPredictor` and `DetectionService`.
- Ingestion endpoints restricted strictly to pre-aggregated tabular formats: JSON payloads (`/api/detect`, `/api/forecast`) and chunked CSV files (`/api/forecast/upload`).
- Strict zero-payload retention enforced in the SQLite schema (`src/database/db.py`) and alert services (`src/app/alert_service.py`).
- Complete absence of packet capture ingestion (PCAP/PCAPNG parsing rejected at API boundary).

### Phase 1 Objective
Phase 1 will bridge the gap between raw binary packet capture files and the machine learning pipeline by:
1. Building an offline **PCAP/PCAPNG Ingestion Engine** that streams, decodes, and validates packet captures without loading entire files into memory;
2. Creating an in-memory **Flow Assembler** that reconstructs bi-directional 5-tuple network conversations and deterministically computes the exact **70 numerical features** required by the existing frozen Random Forest detection classifier;
3. Implementing a privacy-preserving **Packet-Level Feature Extractor** that computes inter-packet timing dynamics, packet size sequences, TCP state progressions, and in-flight payload Shannon entropy without permanently storing raw byte payloads;
4. Adding a dedicated offline ingestion endpoint (`POST /api/detect/pcap`) while leaving all existing CSV/JSON detection and forecasting workflows 100% operational and regression-free.

---

## 2. Distinction: Existing Capabilities vs. Proposed Functionality

To maintain complete transparency and technical rigor, the table below clearly separates what is currently operational from what will be built in Phase 1:

| Architectural Component | Existing Operational Baseline | Proposed Phase 1 Implementation |
|---|---|---|
| **Input File Formats** | CSV files only (`.csv` via `/api/forecast/upload`). Raw PCAP/PCAPNG uploads are rejected with HTTP 400. | Standard Libpcap (`.pcap`) and PCAP Next Generation (`.pcapng`) binary captures. |
| **Ingestion Pipeline** | `ForecastingAggregator.process_csv()` reads 13 tabular columns using `pandas.read_csv(chunksize=100000)`. | `PcapParser` streaming packet generator decoding Ethernet, IPv4, TCP, UDP, ICMP frames. |
| **Flow Feature Generation** | Pre-computed externally (e.g. CICFlowMeter); `DetectionPreprocessor` only handles NaN imputation and scaling. | `FlowAssembler` creates flows dynamically from raw packets and calculates all 70 CICFlowMeter-equivalent features in real time. |
| **Packet-Level Features** | **None.** No packet-level sequences, header timing arrays, or payload properties are extracted. | Per-packet IAT sequences, length vectors, TCP window trajectories, and in-flight Shannon entropy aggregates. |
| **Payload Handling** | Policy states "Zero payload retention", but only because raw packets were never ingested. | Enforced in-memory scrubber: payload byte arrays are evaluated for Shannon entropy and immediately dereferenced for GC. |
| **Detection Service Binding** | Accepts JSON list of 70-feature dictionaries via `POST /api/detect`. | Reassembled flows pass directly into existing `DetectionService.detect_flows()` without changing the model or preprocessing artifacts. |
| **Forecasting Bridge** | Temporal 60s windows generated from CSV timestamps. | Reassembled flows with timestamps can optionally be piped into `ForecastingAggregator` to forecast future attack windows. |

---

## 3. Reconstruction of the 70 Detection Features from Raw Packets

The frozen Random Forest detection model (`models/saved_models/detection/random_forest_multiclass.joblib`) expects an ordered array of 70 numerical features specified in `models/saved_models/detection/detection_features.json`.

The proposed `FlowAssembler` will implement the standard bi-directional flow model used by CICFlowMeter:

### 3.1 Flow Key & Directionality
A flow is uniquely identified by the 5-tuple:
$$\text{Key} = (\text{IP}_{src}, \text{IP}_{dst}, \text{Port}_{src}, \text{Port}_{dst}, \text{Protocol})$$

- **Forward Direction ($fwd$):** Packets traveling in the direction of the flow's initial packet ($A \to B$).
- **Backward Direction ($bwd$):** Packets traveling in the reverse direction ($B \to A$).
- **Flow Lifespan:** A flow terminates if:
  1. The idle time between consecutive packets exceeds the flow inactivity timeout ($T_{idle} > 120.0$ seconds);
  2. The total flow duration exceeds the maximum flow lifetime ($T_{active} > 600.0$ seconds);
  3. A TCP connection teardown occurs (FIN/ACK handshake or RST packet observed).

### 3.2 Mathematical Formulation of the 70 Features

The 70 features are partitioned into 8 functional categories, computed directly from packet stream aggregates:

```
+--------------------------------------------------------------------------------------------------+
|                                70 FLOW FEATURES RECONSTRUCTION                                   |
+------------------------------------+-------------------------------------------------------------+
| Category                           | Features & Calculation Formula                              |
+------------------------------------+-------------------------------------------------------------+
| 1. Endpoint & Duration (2 feats)   | - Destination Port: dst_port of forward direction         |
|                                    | - Flow Duration: (t_last - t_first) in microseconds (us)    |
+------------------------------------+-------------------------------------------------------------+
| 2. Volume & Segment Lengths        | - Total Fwd Packets (N_fwd), Total Backward Packets (N_bwd)  |
|    (12 feats)                      | - Total Length of Fwd/Bwd Packets: sum(L_fwd), sum(L_bwd)   |
|                                    | - Fwd Packet Length Max/Min/Mean/Std                        |
|                                    | - Bwd Packet Length Max/Min/Mean/Std                        |
+------------------------------------+-------------------------------------------------------------+
| 3. Flow Rates (4 feats)            | - Flow Bytes/s: (Total Bytes) / (Duration_sec)              |
|                                    | - Flow Packets/s: (Total Packets) / (Duration_sec)          |
|                                    | - Fwd Packets/s: N_fwd / Duration_sec                       |
|                                    | - Bwd Packets/s: N_bwd / Duration_sec                       |
+------------------------------------+-------------------------------------------------------------+
| 4. Inter-Arrival Times (IAT)       | - Flow IAT Mean/Std/Max/Min: dt_i = t_i - t_{i-1} (us)      |
|    (14 feats)                      | - Fwd IAT Total/Mean/Std/Max/Min: consecutive forward dt    |
|                                    | - Bwd IAT Total/Mean/Std/Max/Min: consecutive backward dt   |
+------------------------------------+-------------------------------------------------------------+
| 5. TCP Flags & Headers (16 feats)  | - Fwd PSH Flags, Fwd URG Flags                              |
|                                    | - Fwd Header Length: sum of IP+TCP header bytes (fwd)       |
|                                    | - Bwd Header Length: sum of IP+TCP header bytes (bwd)       |
|                                    | - Fwd Header Length.1: identical duplicate of Fwd Header L  |
|                                    | - Global TCP Flags: FIN, SYN, RST, PSH, ACK, URG, CWE, ECE  |
|                                    | - min_seg_size_forward: min TCP header size in fwd (bytes)  |
+------------------------------------+-------------------------------------------------------------+
| 6. Global Packet Sizes (7 feats)   | - Min/Max Packet Length across all packets                  |
|                                    | - Packet Length Mean, Std, Variance                         |
|                                    | - Average Packet Size: (Total Bytes) / (Total Packets)      |
|                                    | - Down/Up Ratio: N_bwd / N_fwd                              |
|                                    | - Avg Fwd/Bwd Segment Size: Mean forward/backward length    |
+------------------------------------+-------------------------------------------------------------+
| 7. Subflow & TCP Windows (6 feats) | - Subflow Fwd/Bwd Packets: identical to flow totals         |
|                                    | - Subflow Fwd/Bwd Bytes: identical to flow totals           |
|                                    | - Init_Win_bytes_forward: initial TCP window (fwd SYN)      |
|                                    | - Init_Win_bytes_backward: initial TCP window (bwd SYN-ACK) |
|                                    | - act_data_pkt_fwd: count of fwd packets with payload > 0   |
+------------------------------------+-------------------------------------------------------------+
| 8. Active & Idle Periods (8 feats) | - Active Mean/Std/Max/Min: period duration before idle      |
|                                    | - Idle Mean/Std/Max/Min: periods where dt > 5.0 seconds     |
+------------------------------------+-------------------------------------------------------------+
```

### 3.3 Handling Constant & Removed Features
During initial training, 8 constant features were eliminated (`models/saved_models/detection/detection_features.json:75`):
`Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`.
The `FlowAssembler` will omit these columns, producing an exact 70-feature dictionary matching the model manifest.

---

## 4. Privacy-Preserving Packet-Level Feature Extraction

### 4.1 Zero Payload Storage Mandate
In strict accordance with the system's security architecture (`src/database/db.py:14`), raw payload contents (such as application payloads, HTTP request bodies, DNS queries, or user credentials) **must never be persisted on disk or retained in memory after feature extraction**.

### 4.2 Non-Persistent Shannon Entropy Calculation
The Shannon entropy of a packet payload quantifies the degree of randomness or compression in the byte distribution:
$$H(B) = -\sum_{i=0}^{255} P(b_i) \log_2 P(b_i)$$
where:
- $B$ is the slice of raw packet bytes representing the transport payload;
- $k$ is the payload length in bytes ($k = |B|$);
- $P(b_i) = \frac{\text{Count of byte value } i}{k}$.

**In-Memory Lifecycle:**
```
+------------------------------------------------------------------------------------+
|                         EPHEMERAL PAYLOAD LIFECYCLE                                |
+------------------------------------------------------------------------------------+
|  [Raw Frame from PCAP]                                                             |
|         |                                                                          |
|         v                                                                          |
|  [IP/TCP Header Decoded] ---> Extract Ports, Flags, Sequence No, Window Size       |
|         |                                                                          |
|         v                                                                          |
|  [Payload Slice Extracted] -> len(payload)                                         |
|         |                     Calculate 256-bin byte frequency histogram           |
|         |                     Compute Shannon Entropy H(B) in [0.0, 8.0]           |
|         v                                                                          |
|  [Payload Memory Purged]  --> del payload_slice (GC sweeps raw bytes immediately)  |
|         |                                                                          |
|         v                                                                          |
|  [Scalar Metrics Retained] -> Entropy Mean, Std, Max, Min recorded on FlowState    |
+------------------------------------------------------------------------------------+
```

### 4.3 Proposed Packet-Level Features
In addition to computing the 70 flow features for detection, `PacketFeatureExtractor` will compute the following non-sensitive temporal vectors and scalar aggregates:

1. **Inter-Arrival Time (IAT) Trajectory:**
   - Vector of packet arrival intervals: $[\Delta t_1, \Delta t_2, \dots, \Delta t_m]$
   - Quantifies jitter, periodic polling (C2 beaconing), and port scanning burst dynamics.
2. **Packet Size Sequence:**
   - Vector of wire lengths: $[L_1, L_2, \dots, L_m]$
   - Captures request-response sizing asymmetries and constant-packet DDoS flooding.
3. **Directional Flow Pattern:**
   - Direction vector: $\mathbf{D} \in \{+1, -1\}^m$ where $+1$ is forward, $-1$ is backward.
4. **TCP Flag State Transition Chain:**
   - Sequence of observed TCP flag transitions (e.g. `['S'] -> ['SA'] -> ['A'] -> ['PA'] -> ['FA']`).
5. **TCP Window Dynamics:**
   - Sequence of advertised window sizes: $[W_1, W_2, \dots, W_m]$ to detect window exhaustion attacks.
6. **Flow Payload Entropy Distribution:**
   - `entropy_mean`: Average Shannon entropy across all non-empty packets in the flow.
   - `entropy_max`: Peak entropy observed (identifies encrypted payloads or shellcode).
   - `entropy_min`: Minimum entropy observed (identifies zero-padded or repetitive commands).
   - `entropy_std`: Entropy dispersion (distinguishes mixed text/binary flows from pure encrypted tunnels).
7. **Header-to-Payload Length Ratio:**
   - Ratio: $\frac{\sum \text{Header Lengths}}{\max(1, \sum \text{Payload Lengths})}$ (identifies control-heavy vs data-heavy flows).

---

## 5. Offline PCAP File Ingestion Engine Architecture

```mermaid
flowchart TD
    subgraph INPUT["1. Input & Validation Layer"]
        UPLOAD["PCAP / PCAPNG File Upload\nPOST /api/detect/pcap"]
        VALIDATE["Format & Header Validator\nMagic Bytes Verification"]
        UPLOAD --> VALIDATE
    end

    subgraph DECODER["2. Streaming Packet Decoder"]
        STREAM["Streaming Packet Generator\n(Memory-Bounded Chunk Iterator)"]
        ETH_IP["Ethernet & IPv4 Frame Decoder\n(Extract IP 5-tuple, TTL, Headers)"]
        TRANS["TCP / UDP / ICMP Decoder\n(Extract Ports, Flags, Win, Payload Slice)"]
        VALIDATE --> STREAM
        STREAM --> ETH_IP
        ETH_IP --> TRANS
    end

    subgraph PACKET_EXTRACT["3. Ephemeral Packet Analysis"]
        ENTROPY["Shannon Entropy Calculator\nH(B) in [0.0, 8.0]"]
        TIMING["Per-Packet Delta Timing & Seq Tracker"]
        TRANS --> ENTROPY
        TRANS --> TIMING
        SCRUB["Payload Buffer Scrubber\n(Immediate Memory De-allocation)"]
        ENTROPY --> SCRUB
    end

    subgraph FLOW_TABLE["4. In-Memory Session Table"]
        HASHTABLE["Bi-Directional 5-Tuple Session Table\n(Key: IP_src, IP_dst, Port_src, Port_dst, Proto)"]
        TIMEOUT["Flow Timeout & Teardown Evaluator\n(Inactivity > 120s / TCP FIN/RST)"]
        TIMING --> HASHTABLE
        SCRUB --> HASHTABLE
        HASHTABLE --> TIMEOUT
    end

    subgraph EMITTER["5. 70-Feature Reassembly & Detection"]
        FEATURE_70["70-Feature Vector Generator\n(Strict CICFlowMeter Parity)"]
        DET_SVC["Existing DetectionService\n(Frozen 15-Class Random Forest)"]
        TIMEOUT --> FEATURE_70
        FEATURE_70 --> DET_SVC
        OUT["JSON Detection Response\n+ Packet Entropy Telemetry"]
        DET_SVC --> OUT
    end
```

### 5.1 Supported File Formats & Magic Byte Validation
The parser will validate the initial 4 bytes of uploaded files before executing decoder loops:

| File Format | Magic Bytes (Hex) | Byte Order | Description |
|---|---|---|---|
| **Standard Libpcap (Microsecond)** | `0xa1, 0xb2, 0xc3, 0xd4` | Big-Endian (Native) | Standard tcpdump / Wireshark capture |
| **Standard Libpcap (Microsecond)** | `0xd4, 0xc3, 0xb2, 0xa1` | Little-Endian (Swapped) | Little-endian captured file |
| **Nanosecond Libpcap** | `0xa1, 0xb2, 0x3c, 0x4d` | Big-Endian (Native) | High-precision capture |
| **Nanosecond Libpcap** | `0x4d, 0x3c, 0xb2, 0xa1` | Little-Endian (Swapped) | High-precision swapped capture |
| **PCAP Next Generation (.pcapng)** | `0x0a, 0x0d, 0x0d, 0x0a` | Big-Endian (SHB) | Section Header Block format |

Any file failing magic byte matching will be immediately rejected with HTTP 400 (`InvalidFileSignature`).

### 5.2 Memory Limits & Streaming Architecture
To prevent Out-Of-Memory (OOM) vulnerabilities when processing large packet captures:
1. **File Size Enforcement:** The web endpoint will enforce a strict upload limit of **100 MB** (configurable via `MAX_PCAP_UPLOAD_BYTES = 104857600`).
2. **Chunked Stream Processing:** The underlying file reader will stream packets iteratively using a fixed read buffer (e.g. 64 KB). The complete file is never loaded into a single contiguous memory block.
3. **Session Table Bound:** The active flow table will maintain a maximum concurrency limit of **50,000 active flows**. If this threshold is approached:
   - Idle flows with no activity for $> 30.0$ seconds are prematurely finalized and emitted;
   - An operational warning is recorded in the diagnostic response metadata.
4. **Temporary File Lifecycle:** Uploaded files will be stored in an isolated OS temporary directory using `tempfile.NamedTemporaryFile`, processed via deterministic stream context managers, and securely unlinked (`os.remove()`) in a `finally:` block regardless of success or exception.

### 5.3 Malformed-PCAP & Fault Tolerance Handling
The parser will feature defensive error handling:
- **Truncated Frames:** If a packet length header indicates more bytes than available in the remaining file, the packet is flagged as truncated. Features are computed from available headers without raising uncaught exceptions.
- **Corrupted Checksums / Header Anomalies:** Packets with invalid IP version ($\ne 4$), truncated header lengths ($IHL < 5$), or invalid TCP data offsets ($offset < 5$) are safely skipped and counted in diagnostic counters (`corrupted_packets_count`).
- **Non-IPv4 / Non-Ethernet Packets:** IPv6 frames, ARP broadcasts, and non-IP layer 3 packets are parsed for byte accounting but excluded from flow generation and counted under `unsupported_protocol_packets`.
- **Zero-Packet PCAPs:** Files containing a valid PCAP header but zero packet records will gracefully return an empty flow list with status `200 OK` and a diagnostic message: `"PCAP contained 0 valid IP flows."`

---

## 6. Preservation of Existing Workflows & Regression Prevention

### 6.1 Unchanged Existing Workflows
1. **JSON Flow Detection (`POST /api/detect`):**
   - Untouched. Accepts the existing JSON flow batch schema.
2. **JSON Forecasting (`POST /api/forecast`):**
   - Untouched. Accepts 29-feature temporal window payloads.
3. **CSV Forecasting Upload (`POST /api/forecast/upload`):**
   - Untouched. Ingests CSV files, executes `ForecastingAggregator`, and forecasts $W_{t+1}$ threats.
4. **Database & Alerts (`/api/metrics`, `/api/history`, `/api/alerts`):**
   - Unaltered schemas and query logic.

### 6.2 New Endpoint Specification: `POST /api/detect/pcap`
- **Method:** `POST`
- **Content-Type:** `multipart/form-data`
- **Parameters:**
  - `file`: Required `.pcap` or `.pcapng` binary file.
  - `save_history`: Optional boolean (`true`/`false`, default: `false`) controlling database audit persistence.
  - `notes`: Optional string description.
- **Processing Pipeline:**
  1. Validate file extension (`.pcap`, `.pcapng`, `.cap`) and magic bytes;
  2. Stream packets through `PcapParser`;
  3. Aggregate sessions through `FlowAssembler`;
  4. Generate list of 70-feature dictionaries;
  5. Pass directly into `DetectionService.detect_flows()`;
  6. Enrich response with packet-level metadata (total packets parsed, duration, mean entropy, corrupted packets skipped);
  7. If `save_history=true`, persist detection session in SQLite via `create_detection_session()`.

---

## 7. Inventory of Proposed New Files & Modified Existing Files

### 7.1 Proposed New Files

| File Path | Component | Responsibility |
|---|---|---|
| `src/ingestion/__init__.py` | Ingestion Package | Package initialization and module exports. |
| `src/ingestion/pcap_parser.py` | PCAP Decoder | Pure-Python streaming binary reader for libpcap and pcapng. Decodes Ethernet, IPv4, TCP, UDP, ICMP frames. |
| `src/ingestion/flow_assembler.py` | Flow Reconstruction | Bi-directional 5-tuple session tracker, timeout management, 70-feature calculation identical to CICFlowMeter. |
| `src/ingestion/packet_features.py` | Packet Analytics | Calculates per-packet IAT trajectories, length sequences, TCP state progressions, and in-flight Shannon entropy. |
| `tests/test_pcap_parser.py` | Unit Test Suite | Tests magic byte validation, corrupted packet handling, truncated files, and zero-packet PCAPs. |
| `tests/test_flow_assembler.py` | Feature Parity Tests | Tests 5-tuple directionality, timeout teardowns, and verifies mathematical parity of all 70 features against CICFlowMeter. |
| `tests/test_packet_features.py` | Security & Privacy Tests | Tests Shannon entropy calculation, verification of zero-payload retention, and packet sequence extraction. |

### 7.2 Proposed Modifications to Existing Files

| File Path | Nature of Modification | Preservation Strategy |
|---|---|---|
| `src/app/routes.py` | Add `POST /api/detect/pcap` endpoint handler. | Existing `/api/detect`, `/api/forecast`, and `/api/forecast/upload` routes remain completely untouched. |
| `src/app/services.py` | Add `detect_pcap_stream()` method to `DetectionService` to coordinate PCAP parsing and model scoring. | Existing `detect_flows()` method remains untouched. |
| `frontend/templates/detection.html` | Add a "PCAP Upload" tab alongside the existing "JSON Input" form. | Retain existing UI layout, styles, and JSON detection capabilities. |
| `frontend/static/js/detection.js` | Add drop-zone handler and AJAX submission to `/api/detect/pcap`. | Existing JSON submit handler remains active. |
| `requirements.txt` | Document optional parser libraries (e.g. `dpkt`), while ensuring `pcap_parser.py` includes a zero-dependency pure-Python fallback. | No breaking changes to existing dependencies. |

---

## 8. Detailed Testing and Verification Strategy

To verify Phase 1 implementation without compromising the existing test suite, testing will be organized into four tiers:

```mermaid
flowchart LR
    Tier1["Tier 1: Parser & Decoder Tests\n- Magic bytes verification\n- Truncated packet recovery\n- Big/Little-endian decoding"] --> Tier2["Tier 2: Flow Math & Parity\n- 70 feature calculation\n- Bi-directional IAT tracking\n- Active/Idle window splitting"]
    Tier2 --> Tier3["Tier 3: Privacy & Security\n- Zero payload memory leak\n- Max flow table cap\n- Shannon entropy correctness"]
    Tier3 --> Tier4["Tier 4: End-to-End & Regression\n- POST /api/detect/pcap API test\n- 227 Python tests pass unchanged\n- 135 Frontend tests pass unchanged"]
```

### 8.1 Synthetic PCAP Generation for Isolated Testing
To ensure tests run completely offline without external network dependencies:
- A test helper `tests/helpers/pcap_builder.py` will construct synthetic binary PCAP byte sequences directly using Python's standard `struct` library.
- Test scenarios will include:
  - Clean TCP 3-way handshake followed by HTTP GET and FIN teardown (verifies flow completion and 70-feature math);
  - UDP port scan sequence (verifies multi-flow creation and destination port diversity);
  - Truncated packet at EOF (verifies graceful recovery);
  - Corrupted header lengths and non-IP frames (verifies defensive skipping);
  - Known byte strings with calculated Shannon entropy (e.g., all identical bytes $\implies H=0.0$, uniform random bytes $\implies H \approx 8.0$).

### 8.2 Feature Parity & Non-Regression Assertions
1. **Manifest Alignment:** Verify `list(flow_dict.keys())` exactly matches the 70 keys in `models/saved_models/detection/detection_features.json`.
2. **Predictor Compatibility:** Pass extracted PCAP flow dictionaries directly into `DetectionPredictor.predict(flows)` and verify that inference completes with valid class labels (e.g., `BENIGN`, `PortScan`) and probability arrays.
3. **Full Regression Run:** Run `pytest tests/` to confirm all 227 existing unit/integration tests continue to pass.

---

## 9. Implementation Checklist & Phased Execution Steps

When approved to move from planning to implementation, execution will follow these exact sequential tasks:

- [ ] **Step 1: Ingestion Infrastructure**
  - Implement `src/ingestion/pcap_parser.py` with pure-Python libpcap and pcapng readers.
  - Create `tests/test_pcap_parser.py` verifying magic bytes, endianness, and malformed frames.
- [ ] **Step 2: Flow Reconstruction & 70-Feature Assembler**
  - Implement `src/ingestion/flow_assembler.py` computing all 70 features.
  - Create `tests/test_flow_assembler.py` verifying mathematical correctness and timeout behavior.
- [ ] **Step 3: Packet-Level Analytics & Shannon Entropy**
  - Implement `src/ingestion/packet_features.py` computing IAT sequences, window dynamics, and payload entropy.
  - Implement memory scrubber ensuring zero payload retention.
  - Create `tests/test_packet_features.py`.
- [ ] **Step 4: API Integration & Service Binding**
  - Implement `DetectionService.detect_pcap_stream()` in `src/app/services.py`.
  - Add `POST /api/detect/pcap` in `src/app/routes.py`.
  - Add integration tests verifying end-to-end PCAP upload and response payload formatting.
- [ ] **Step 5: Frontend UI Upload Tab**
  - Add PCAP drag-and-drop tab in `frontend/templates/detection.html` and `detection.js`.
- [ ] **Step 6: Final Verification & Regression Test**
  - Run full test suite (`pytest` and `npm test`).
  - Document Phase 1 verification in `docs/production/PHASE_1_PCAP_VERIFICATION_REPORT.md`.

---

## 10. Conclusion

This implementation plan establishes a complete, robust, and privacy-preserving bridge between raw network packet captures and the existing attack detection engine. By strictly isolating packet parsing, streaming memory bounds, zeroing out payloads after entropy calculation, and generating exact 70-feature dictionaries, Phase 1 fulfills the core ingestion requirements of SIH26153 while preserving 100% of existing production functionality.
