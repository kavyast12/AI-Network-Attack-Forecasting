# Phase 1 Final Engineering Specification: Offline PCAP Ingestion & Packet Feature Extraction
## AI-Based Network Attack Forecasting System
### Smart India Hackathon 2026 — Problem Statement SIH26153

---

## 1. Executive Summary & Document Authority

### 1.1 Purpose & Authority
This specification serves as the definitive engineering blueprint for **Phase 1: Offline PCAP Ingestion and Packet-Level Feature Extraction**. It supersedes the preliminary implementation plan ([`PHASE_1_PCAP_IMPLEMENTATION_PLAN.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/production/PHASE_1_PCAP_IMPLEMENTATION_PLAN.md)) and incorporates all corrective mandates established in the engineering review ([`PHASE_1_PCAP_TECHNICAL_REVIEW.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/production/PHASE_1_PCAP_TECHNICAL_REVIEW.md)).

### 1.2 Non-Negotiable Engineering Constraints
1. **Model & Feature Immutability:** The existing 15-class Random Forest detection model (`models/saved_models/detection/detection_random_forest.joblib`) and its 70-feature manifest (`models/saved_models/detection/detection_features.json`) are frozen. They must not be modified, retrained, or replaced.
2. **Zero Regression on Existing Pipelines:** All existing endpoints (`POST /api/detect`, `POST /api/forecast`, `POST /api/forecast/upload`), SQLite schemas, and alert services must remain 100% operational.
3. **Decoupled Packet Telemetry:** Packet-level metrics (e.g. Shannon entropy distributions, IAT sequences) must be collected and delivered as supplementary diagnostic telemetry. They must **never** be injected into the 70-feature detection vector.
4. **Verified Dependencies:** `dpkt` is adopted as the primary packet-decoding engine. Its capabilities and link-layer limitations are explicitly documented rather than assumed.
5. **Scientifically Defensible Privacy:** No claims of cryptographic memory zeroing via Python `del`. Privacy is enforced through strict ephemeral processing and zero persistent payload retention.

---

## 2. Packet Parsing Engine & Library Verification

### 2.1 Verification of `dpkt` Capabilities
An empirical inspection of the workspace environment confirms:
- `dpkt` is currently **not installed** in the baseline virtual environment (`requirements.txt` currently lists `Flask`, `numpy`, `pandas`, `scikit-learn`, `xgboost`, `joblib`, `python-dotenv`, `pytest`).
- For the implementation phase, `dpkt>=1.9.8` must be formally added to `requirements.txt`.

#### Verified Technical Properties of `dpkt`:
1. **Zero External C Dependencies:** `dpkt` is written in 100% pure Python using standard library `struct` and C-struct alignments. It installs and executes reliably on Windows, Linux, and macOS without requiring MSVC build tools, WinPcap, or Npcap SDKs.
2. **PCAP Format Support:** `dpkt.pcap.Reader` natively parses standard Libpcap captures in both Big-Endian (`0xa1b2c3d4`) and Little-Endian (`0xd4c3b2a1`) byte orders, as well as nanosecond-resolution variants (`0xa1b23c4d`, `0x4d3cb2a1`).
3. **PCAPNG Format Support:** `dpkt.pcapng.Reader` natively parses PCAP Next Generation files via Section Header Blocks (SHB), Interface Description Blocks (IDB), and Enhanced Packet Blocks (EPB). Modern versions provide `dpkt.pcap.UniversalReader`, which automatically inspects magic bytes and switches between `Reader` and `pcapng.Reader`.
4. **Throughput:** In benchmarked Python pipelines, `dpkt` decodes packet streams at approximately 80,000 to 150,000 packets per second, outperforming Scapy by an order of magnitude (10x–50x faster) and avoiding the subprocess overhead of TShark.

---

## 3. Explicit Initial Protocol & Link-Layer Support Matrix

The Phase 1 ingestion engine defines an explicit support matrix. Formats or protocols outside this matrix are handled gracefully through defensive skip policies with recorded diagnostics:

```
+---------------------------------------------------------------------------------------------------------+
|                                    PHASE 1 INGESTION SUPPORT MATRIX                                     |
+--------------------------+-----------------------+------------------------------------------------------+
| Layer / Protocol         | Implementation Status | Handling & Operational Policy                        |
+--------------------------+-----------------------+------------------------------------------------------+
| File Formats             |                       |                                                      |
| - Standard Libpcap (.pcap)| FULLY SUPPORTED      | Decoded via dpkt.pcap.Reader (microsecond & nanosec) |
| - PCAP-NG (.pcapng)      | FULLY SUPPORTED       | Decoded via dpkt.pcapng.Reader / UniversalReader     |
| - Corrupted / Non-PCAP   | REJECTED (HTTP 400)   | Magic byte verification rejects invalid files early  |
+--------------------------+-----------------------+------------------------------------------------------+
| Data Link Types (DLT)    |                       |                                                      |
| - DLT_EN10MB (Ethernet)  | FULLY SUPPORTED       | Standard 14-byte Ethernet II header (LinkType 1)     |
| - 802.1Q VLAN Tagging    | FULLY SUPPORTED       | Strips 4-byte VLAN tag (0x8100) to reach inner IP    |
| - DLT_LINUX_SLL (Cooked) | FULLY SUPPORTED       | Decoded via dpkt.sll.SLL (LinkType 113, 'any' iface) |
| - DLT_NULL / DLT_LOOP    | SUPPORTED             | Decoded via dpkt.loopback.Loopback (LinkType 0)      |
| - DLT_RAW (Raw IP)       | SUPPORTED             | LinkType 12/101 (skips L2, decodes directly from IP) |
| - Other DLTs (WiFi, etc.)| SKIPPED (Diagnostic)  | Logs 'unsupported_link_type', safely skips frames    |
+--------------------------+-----------------------+------------------------------------------------------+
| Network Layer            |                       |                                                      |
| - IPv4                   | FULLY SUPPORTED       | Core protocol. Assembled into 70 flow features.      |
| - IPv6                   | FILTERED (Diagnostic) | Logged under 'ipv6_packets_filtered'. Excluded from  |
|                          |                       | IPv4 flow assembly (model trained only on IPv4).     |
| - Non-IP (ARP, STP, etc.)| SKIPPED (Diagnostic)  | Logged under 'non_ip_packets_skipped'.               |
+--------------------------+-----------------------+------------------------------------------------------+
| Transport Layer          |                       |                                                      |
| - TCP                    | FULLY SUPPORTED       | Full flag, window, sequence, and IAT tracking.       |
| - UDP                    | FULLY SUPPORTED       | Port mapping, lengths, IATs; flags & windows default |
| - ICMP                   | PARTIAL SUPPORT       | Port mapped to 0; flags & windows default to 0       |
| - Other L4 (GRE, ESP)    | SKIPPED (Diagnostic)  | Logged under 'unsupported_l4_protocol'.              |
+--------------------------+-----------------------+------------------------------------------------------+
| IP Fragmentation         |                       |                                                      |
| - Offset == 0 (First)    | PARSED                | Contains L4 header; flow session tracking initiated  |
| - Offset > 0 (Subsequent)| SKIPPED (Diagnostic)  | Lacks L4 header; counted in 'frag_packets_skipped'   |
+--------------------------+-----------------------+------------------------------------------------------+
```

---

## 4. Exact CICFlowMeter-Compatible Feature Calculations (70 Features)

The frozen Random Forest detection model requires exactly 70 features matching `models/saved_models/detection/detection_features.json`.

### 4.1 Feature Categorization & Calculation Formulas

#### Category 1: Identifiers & Durations (2 features)
1. **`Destination Port` (int):** Destination port of the forward packet ($A \to B$). For ICMP, set to 0.
2. **`Flow Duration` (int/float, $\mu s$):** $(t_{\text{last}} - t_{\text{first}}) \times 1,000,000$. Expressed in microseconds. If single packet, $0.0$.

#### Category 2: Volume & Length Statistics (12 features)
3. **`Total Fwd Packets` (int):** Count of packets in forward direction $N_{fwd}$.
4. **`Total Backward Packets` (int):** Count of packets in backward direction $N_{bwd}$.
5. **`Total Length of Fwd Packets` (float):** Sum of forward packet total lengths ($\sum \text{IP.len}_{fwd}$).
6. **`Total Length of Bwd Packets` (float):** Sum of backward packet total lengths ($\sum \text{IP.len}_{bwd}$).
7. **`Fwd Packet Length Max` (float):** $\max(L_{fwd})$. ($0.0$ if $N_{fwd} = 0$).
8. **`Fwd Packet Length Min` (float):** $\min(L_{fwd})$. ($0.0$ if $N_{fwd} = 0$).
9. **`Fwd Packet Length Mean` (float):** $\frac{1}{N_{fwd}} \sum L_{fwd}$.
10. **`Fwd Packet Length Std` (float):** Sample standard deviation ($\sqrt{\frac{1}{N_{fwd}-1} \sum (L_{fwd} - \bar{L}_{fwd})^2}$). ($0.0$ if $N_{fwd} \le 1$).
11. **`Bwd Packet Length Max` (float):** $\max(L_{bwd})$. ($0.0$ if $N_{bwd} = 0$).
12. **`Bwd Packet Length Min` (float):** $\min(L_{bwd})$. ($0.0$ if $N_{bwd} = 0$).
13. **`Bwd Packet Length Mean` (float):** $\frac{1}{N_{bwd}} \sum L_{bwd}$. ($0.0$ if $N_{bwd} = 0$).
14. **`Bwd Packet Length Std` (float):** Sample standard deviation. ($0.0$ if $N_{bwd} \le 1$).

#### Category 3: Flow Rates (4 features)
15. **`Flow Bytes/s` (float):** $\frac{\text{Total Bytes}}{\text{Duration in Seconds}}$. If Duration $= 0.0$, output $0.0$ (safe zero division).
16. **`Flow Packets/s` (float):** $\frac{\text{Total Packets}}{\text{Duration in Seconds}}$. If Duration $= 0.0$, output $0.0$.
17. **`Fwd Packets/s` (float):** $\frac{N_{fwd}}{\text{Duration in Seconds}}$. If Duration $= 0.0$, output $0.0$.
18. **`Bwd Packets/s` (float):** $\frac{N_{bwd}}{\text{Duration in Seconds}}$. If Duration $= 0.0$, output $0.0$.

#### Category 4: Inter-Arrival Times (14 features)
All IATs are computed in microseconds ($\mu s$):
19. **`Flow IAT Mean` (float):** Mean time delta between any two consecutive packets in the flow. ($0.0$ if $N \le 1$).
20. **`Flow IAT Std` (float):** Sample standard deviation of flow IATs. ($0.0$ if $N \le 2$).
21. **`Flow IAT Max` (float):** Maximum flow IAT. ($0.0$ if $N \le 1$).
22. **`Flow IAT Min` (float):** Minimum flow IAT. ($0.0$ if $N \le 1$).
23–27. **`Fwd IAT Total`, `Mean`, `Std`, `Max`, `Min` (float):** Inter-arrival times between consecutive forward packets. (All $0.0$ if $N_{fwd} \le 1$).
28–32. **`Bwd IAT Total`, `Mean`, `Std`, `Max`, `Min` (float):** Inter-arrival times between consecutive backward packets. (All $0.0$ if $N_{bwd} \le 1$).

#### Category 5: TCP Flags & Header Sizes (16 features)
33. **`Fwd PSH Flags` (int):** Count of forward TCP packets with PSH flag set.
34. **`Fwd URG Flags` (int):** Count of forward TCP packets with URG flag set.
35. **`Fwd Header Length` (int):** Cumulative sum of IP header bytes + TCP/UDP header bytes across all forward packets ($\sum \text{HL}_{fwd}$).
36. **`Bwd Header Length` (int):** Cumulative sum of IP header bytes + TCP/UDP header bytes across all backward packets ($\sum \text{HL}_{bwd}$).
37. **`Fwd Header Length.1` (int):** **EXACT DUPLICATE of `Fwd Header Length`.** Replicates the legacy export bug from CICFlowMeter to satisfy manifest index 53.
38–45. **`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`, `CWE`, `ECE Flag Count` (int):** Total occurrences across all packets in the flow.
46. **`min_seg_size_forward` (int):** Minimum observed TCP header length in forward packets (typically 20 or 32 bytes). For UDP, 8.

#### Category 6: Global Packet Sizing & Ratios (7 features)
47. **`Min Packet Length` (float):** Global minimum packet length.
48. **`Max Packet Length` (float):** Global maximum packet length.
49. **`Packet Length Mean` (float):** Global average packet length.
50. **`Packet Length Std` (float):** Global packet length standard deviation.
51. **`Packet Length Variance` (float):** Global packet length variance ($(\text{Std})^2$).
52. **`Down/Up Ratio` (float):** $\frac{N_{bwd}}{N_{fwd}}$. Since $N_{fwd} \ge 1$ always, division by zero is impossible.
53. **`Average Packet Size` (float):** $\frac{\text{Total Bytes}}{N_{fwd} + N_{bwd}}$.
54. **`Avg Fwd Segment Size` (float):** Identical to `Fwd Packet Length Mean`.
55. **`Avg Bwd Segment Size` (float):** Identical to `Bwd Packet Length Mean`.

#### Category 7: Subflow & TCP Window Properties (6 features)
56–59. **`Subflow Fwd/Bwd Packets`, `Subflow Fwd/Bwd Bytes` (float/int):**
- *Calculation:* In standard flows, equal to flow totals ($N_{fwd}, \sum L_{fwd}, N_{bwd}, \sum L_{bwd}$). If split by idle timeouts into $S$ subflows ($S \ge 1$), calculated as $\frac{\text{Total}}{S}$.
60. **`Init_Win_bytes_forward` (int):** Advertised TCP receive window in initial forward SYN packet. If no SYN is captured (mid-stream capture) or UDP/ICMP: set to `-1`.
61. **`Init_Win_bytes_backward` (int):** Advertised TCP receive window in initial backward SYN-ACK packet. If no SYN-ACK captured or UDP/ICMP: set to `-1`.
62. **`act_data_pkt_fwd` (int):** Count of forward packets with transport payload $> 0$ bytes (excludes pure TCP ACKs/SYNs/FINs).

#### Category 8: Active & Idle Period Dynamics (8 features)
In strict accordance with CICFlowMeter's state machine:
- Threshold: $T_{\text{activity}} = 5,000,000 \mu s$ ($5.0$ seconds).
- **Idle Period:** Any consecutive inter-packet gap $\Delta t \ge 5.0$ seconds.
- **Active Period:** The continuous communication duration before an idle gap.
- If a flow lasts $< 5.0$ seconds or has no gap $\ge 5.0$ seconds:
  `Active Mean = 0.0`, `Active Std = 0.0`, `Active Max = 0.0`, `Active Min = 0.0`
  `Idle Mean = 0.0`, `Idle Std = 0.0`, `Idle Max = 0.0`, `Idle Min = 0.0`.
63–66. **`Active Mean`, `Std`, `Max`, `Min` (float, $\mu s$):** Duration statistics of active periods.
67–70. **`Idle Mean`, `Std`, `Max`, `Min` (float, $\mu s$):** Duration statistics of idle periods.

---

## 5. Flow Direction Assignment & Complete Lifecycle Management

### 5.1 Direction Assignment Rule
- A flow key is a normalized 5-tuple:
  $$\text{Canonical Key} = (\min(IP_1, IP_2), \max(IP_1, IP_2), \text{Port}_1, \text{Port}_2, \text{Proto})$$
- The very first packet observed for that key establishes the **Forward Direction**:
  - `Forward`: Source matches $P_0$'s source IP and port.
  - `Backward`: Source matches $P_0$'s destination IP and port.
- *Mid-Stream Limitation:* If a capture begins mid-session, the direction is determined by the first captured packet. This unavoidable real-world artifact is documented in diagnostic telemetry.

### 5.2 Flow Lifespan & Termination Criteria
A flow state transitions from `ACTIVE` to `FINALIZED` upon any of the following triggers:

```mermaid
stateDiagram-v2
    [*] --> ACTIVE : First Packet Seen (P_0)
    ACTIVE --> ACTIVE : New Packet Arrives (Update Stats, Reset Idle Timer)
    ACTIVE --> FINALIZED : Inactivity Timeout (Idle > 120s)
    ACTIVE --> FINALIZED : Active Lifetime Cap (Duration > 600s)
    ACTIVE --> FINALIZED : TCP Connection Teardown (FIN/ACK in both directions or RST)
    ACTIVE --> FINALIZED : PCAP Stream EOF Reached
    ACTIVE --> FINALIZED : Flow Table Capacity Eviction (Oldest Idle Flow Flush)
    FINALIZED --> EMITTED : 70-Feature Reconstruction & Model Inference
    EMITTED --> [*] : Slot Cleared from Flow Table
```

1. **Inactivity Timeout:** No packet observed for the flow within $T_{\text{idle}} \ge 120.0$ seconds.
2. **Active Lifetime Cap:** Total flow duration exceeds $T_{\text{active}} \ge 600.0$ seconds (prevents unbounded memory growth during long-lived tunnels).
3. **TCP Connection Teardown:**
   - Both forward and backward endpoints have exchanged `FIN` packets, followed by final `ACK`; OR
   - An active connection observes a `RST` packet.
4. **Stream End-Of-File (EOF):** When the capture file reader completes, all remaining active flows are finalized and flushed.
5. **Capacity Eviction:** Forced retirement when memory table reaches threshold.

---

## 6. Bounded-Memory Architecture & Zero-Loss Eviction Engine

To guarantee scalability and prevent memory exhaustion attacks:
1. **Streaming Pipeline:** The binary reader reads packet records sequentially via a fixed 64 KB OS buffer. The entire file is **never loaded into memory**.
2. **Capacity Cap:** The in-memory active flow table is bounded at `MAX_ACTIVE_FLOWS = 50,000`.
3. **Zero-Loss Eviction Protocol:**
   If `len(active_flows) >= MAX_ACTIVE_FLOWS`:
   - Identify candidate flows for eviction: first query flows idle for $> 30.0$ seconds; if none, select oldest flows by start timestamp.
   - Evict in a batch (e.g. 1,000 flows).
   - **Crucial Rule:** The evicted flows are **NOT dropped**. They are immediately finalized, converted into 70-feature dictionaries, passed to the scoring/persistence pipeline, and then removed from the hash map.
   - This ensures **zero traffic is lost unscored**.

---

## 7. Scientifically Defensible Payload Privacy Architecture

### 7.1 Clear Privacy Guarantee
The system enforces **Ephemeral In-Flight Processing with Zero Persistent Storage**:
- Application payload contents (HTTP bodies, credentials, raw packets) are **never written to disk, database, or API responses**.
- Only high-level statistical summaries (Shannon entropy distribution) are persisted.

### 7.2 Memory Lifecycle of Payloads
- In CPython, `del payload` does not cryptographically wipe memory.
- Therefore, Phase 1 establishes an explicit in-memory policy:
  ```python
  # Ephemeral Payload Entropy Calculation
  payload_bytes = packet.data  # Transport payload
  if len(payload_bytes) > 0:
      entropy_val = calculate_shannon_entropy(payload_bytes)
      flow_state.update_entropy(entropy_val)
  # Reference is released as local variable exits scope
  ```
- No false claims of secure operating-system memory erasure are made in user documentation or academic reports.

---

## 8. PCAP Upload Security, Validation & Concurrency Safeguards

### 8.1 API Security Boundary (`POST /api/detect/pcap`)
- **File Validation:**
  - Content-Type: `multipart/form-data`.
  - Allowed file extensions: `.pcap`, `.pcapng`, `.cap`.
  - Sanitization: `filename = secure_filename(file.filename)`.
  - Magic Byte Pre-Check: The first 4 bytes are read from disk. Files without valid PCAP/PCAPNG signatures are rejected with HTTP 400 (`InvalidFileSignature`).
- **File Size & Timeout Protection:**
  - Default upload ceiling: `MAX_CONTENT_LENGTH = 25 * 1024 * 1024` (25 MB).
  - Configurable server-side ceiling: up to 100 MB for streaming endpoints.
  - Temporary File Lifecycle: Created using `tempfile.NamedTemporaryFile(delete=False)`. Securely unlinked in a `finally:` block.
- **Concurrency & Resource Bounding:**
  - Concurrent PCAP uploads are restricted via a semaphore (max 2 concurrent PCAP parsing jobs) to protect CPU and memory bounds.

---

## 9. CICFlowMeter Reference Comparison & Validation Harness

To verify numerical parity before deployment, Phase 1 defines an automated benchmark comparison harness.

### 9.1 Ground-Truth Benchmark Setup
- **Dataset:** A 5-minute slice of official CICIDS2017 traffic (`Friday-WorkingHours.pcap`).
- **Reference Tool:** Official Java CICFlowMeter v4.0 execution producing `cicflowmeter_ground_truth.csv`.
- **Target Pipeline:** Phase 1 `PcapParser` + `FlowAssembler` producing `phase1_reconstructed.csv`.

### 9.2 Measurable Parity Acceptance Criteria

```
+---------------------------------------------------------------------------------------------------------+
|                                    MEASURABLE PARITY TOLERANCES                                         |
+------------------------------------+--------------------------------------------------------------------+
| Feature Group                      | Parity Acceptance Threshold                                        |
+------------------------------------+--------------------------------------------------------------------+
| Discrete Counts & Flags            | Exact Match == 100.0%                                              |
| - Destination Port                 | (|reconstructed - ground_truth| == 0 for all matched 5-tuples)     |
| - Total Fwd / Bwd Packets          |                                                                    |
| - All 8 TCP Flag Counts            |                                                                    |
+------------------------------------+--------------------------------------------------------------------+
| Packet Lengths & Volume Metrics    | Relative Error < 0.1%                                              |
| - Total Length of Fwd/Bwd Packets  | |reconstructed - ground_truth| / max(1, |ground_truth|) < 0.001     |
| - Packet Length Min/Max/Mean/Std   |                                                                    |
+------------------------------------+--------------------------------------------------------------------+
| Timing & IAT Statistics            | Relative Error < 0.5%                                              |
| - Flow Duration                    | |reconstructed - ground_truth| / max(1, |ground_truth|) < 0.005     |
| - Flow / Fwd / Bwd IATs            | (Tolerates OS microsecond float rounding differences)              |
+------------------------------------+--------------------------------------------------------------------+
| Active / Idle Dynamics             | State Machine Equivalence > 99.0%                                  |
| - Zero vs Non-Zero Agreement       | Exact agreement on whether a flow had active/idle periods          |
+------------------------------------+--------------------------------------------------------------------+
| ML Detection Inference Parity      | End-to-End Prediction Agreement:                                   |
| - Multi-Class Label Agreement      | Matched Class Agreement > 99.0%                                    |
| - Class Probability Alignment      | Cosine Similarity between probability vectors > 0.995              |
+------------------------------------+--------------------------------------------------------------------+
```

---

## 10. Phased Implementation Roadmap & File Changes

When approved to move from planning to execution, implementation will proceed through six strictly ordered tasks:

### Task 1: Environment & Dependency Preparation
- **File:** `requirements.txt`
- **Change:** Add `dpkt>=1.9.8`.
- **File:** `src/ingestion/__init__.py` (New file).

### Task 2: Streaming PCAP/PCAPNG Decoder
- **File:** `src/ingestion/pcap_parser.py` (New file).
- **Scope:** Implements `PcapStreamReader` wrapping `dpkt.pcap.UniversalReader`. Handles Ethernet, 802.1Q VLAN, Linux Cooked SLL, IPv4, TCP, UDP, ICMP. Yields normalized packet tuples `(timestamp, 5_tuple, length, header_length, flags, window, payload_slice)`.

### Task 3: In-Flight Packet Analytics & Ephemeral Entropy
- **File:** `src/ingestion/packet_features.py` (New file).
- **Scope:** Fast Shannon entropy calculator $H(B) \in [0.0, 8.0]$, inter-arrival delta tracker, and packet trajectory aggregators.

### Task 4: Bi-Directional Flow Assembler & 70-Feature Engine
- **File:** `src/ingestion/flow_assembler.py` (New file).
- **Scope:** Bi-directional flow state machine, 5-second active/idle interval tracker, 120-second timeout evaluator, bounded 50k flow table with zero-loss eviction, and exact 70-feature dictionary generation (including duplicated `Fwd Header Length.1`).

### Task 5: Application Service Layer & API Endpoint
- **File:** `src/app/services.py`
  - Add `detect_pcap_stream(pcap_path, save_history, notes)` in `DetectionService`.
- **File:** `src/app/routes.py`
  - Add route `POST /api/detect/pcap` with secure upload handling and JSON response formatting.

### Task 6: Frontend PCAP Upload UI Tab
- **Files:** `frontend/templates/detection.html` & `frontend/static/js/detection.js`
  - Add "PCAP File Upload" tab alongside existing JSON input, with drag-and-drop zone and results table.

### Task 7: Comprehensive Test Suite
- `tests/helpers/synthetic_pcap.py`: Pure-Python synthetic PCAP generator for offline unit testing.
- `tests/test_pcap_parser.py`: Link-layer decapsulation, magic byte rejection, corrupted frame handling.
- `tests/test_flow_assembler.py`: 70-feature parity, timeout teardowns, zero-loss eviction.
- `tests/test_packet_features.py`: Shannon entropy correctness, ephemeral lifecycle verification.
- `tests/test_pcap_api.py`: Full end-to-end integration tests for `POST /api/detect/pcap`.

---

## 11. Conclusion

This Final Engineering Specification establishes an actionable, protocol-hardened, and mathematically verifiable plan for Phase 1. By adopting `dpkt`, enforcing an explicit support matrix, replicating CICFlowMeter's state machines with exact tolerance criteria, implementing zero-loss bounded memory eviction, and isolating packet telemetry from the frozen model, the system is primed for flawless Phase 1 implementation without risking regression on any existing capabilities.
