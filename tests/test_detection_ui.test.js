/**
 * Unit Tests for Attack Detection Interface Logic (Phase 7.2.2)
 * Tests CSV parsing, whitespace-padded header normalization, 70-feature pre-flight validation,
 * ground-truth Label isolation, numeric type conversion, chunking, KPI calculations,
 * and enriched CSV generation.
 * Uses Node.js native test runner (node:test) and assert (node:assert).
 */

const { test, describe, beforeEach } = require("node:test");
const assert = require("node:assert");

// Setup minimal DOM mock before requiring detection.js
function createMockElement(id) {
    return {
        id,
        className: "",
        textContent: "",
        innerHTML: "",
        value: "",
        disabled: false,
        classList: {
            _classes: new Set(),
            add(c) { this._classes.add(c); },
            remove(c) { this._classes.delete(c); },
            contains(c) { return this._classes.has(c); }
        },
        style: {},
        addEventListener: () => {},
        setAttribute: () => {},
        getAttribute: () => null
    };
}

let mockElements = {};

global.document = {
    addEventListener: () => {},
    getElementById(id) {
        if (!mockElements[id]) {
            mockElements[id] = createMockElement(id);
        }
        return mockElements[id];
    },
    querySelectorAll() {
        return [];
    }
};

global.window = {};

const detection = require("../frontend/static/js/detection.js");
const {
    EXPECTED_70_FEATURES,
    DEMO_PRESETS,
    splitCSVLine,
    parseCSV,
    normalizeAndDeduplicateHeaders,
    validateCSVHeader,
    extractFlowRecords,
    chunkArray,
    calculateTriageKPIs,
    generateEnrichedCSV
} = detection;

describe("Attack Detection Interface Logic (Phase 7.2.2)", () => {

    test("1. EXPECTED_70_FEATURES manifest matches exact 70 model features", () => {
        assert.equal(EXPECTED_70_FEATURES.length, 70);
        assert.ok(EXPECTED_70_FEATURES.includes("Destination Port"));
        assert.ok(EXPECTED_70_FEATURES.includes("Flow Duration"));
        assert.ok(EXPECTED_70_FEATURES.includes("Fwd Header Length.1"));
        assert.ok(EXPECTED_70_FEATURES.includes("Idle Min"));
        // Target label must not be in model features
        assert.ok(!EXPECTED_70_FEATURES.includes("Label"));
        assert.ok(!EXPECTED_70_FEATURES.includes("label"));
        // Dropped constant features must not be in model features
        assert.ok(!EXPECTED_70_FEATURES.includes("Bwd PSH Flags"));
        assert.ok(!EXPECTED_70_FEATURES.includes("Bwd URG Flags"));
    });

    describe("CSV Parsing and Line Splitting", () => {
        test("2. splitCSVLine splits unquoted and quoted values correctly", () => {
            const line = '80, 1000, 2, "Web Attack, XSS", 50.5';
            const parsed = splitCSVLine(line);
            assert.deepEqual(parsed, ["80", "1000", "2", "Web Attack, XSS", "50.5"]);
        });

        test("3. splitCSVLine handles empty strings and single elements", () => {
            assert.deepEqual(splitCSVLine(""), []);
            assert.deepEqual(splitCSVLine("   "), [""]);
            assert.deepEqual(splitCSVLine("443"), ["443"]);
        });

        test("4. parseCSV parses multi-line text with CRLF and LF", () => {
            const csvText = 'Destination Port,Flow Duration\r\n80,1000\n443,2500\r\n\r\n';
            const result = parseCSV(csvText);
            assert.deepEqual(result.headers, ["Destination Port", "Flow Duration"]);
            assert.equal(result.rows.length, 2);
            assert.deepEqual(result.rows[0], ["80", "1000"]);
            assert.deepEqual(result.rows[1], ["443", "2500"]);
        });

        test("5. parseCSV returns empty structures for invalid or empty text", () => {
            assert.deepEqual(parseCSV(""), { headers: [], rows: [] });
            assert.deepEqual(parseCSV(null), { headers: [], rows: [] });
            assert.deepEqual(parseCSV("   \r\n  "), { headers: [], rows: [] });
        });
    });

    describe("Header Normalization and Pre-Flight Validation", () => {
        test("6. validateCSVHeader accepts exact 70 features", () => {
            const headers = [...EXPECTED_70_FEATURES];
            const val = validateCSVHeader(headers);
            assert.equal(val.isValid, true);
            assert.equal(val.missingFeatures.length, 0);
            assert.equal(val.featureCountFound, 70);
            assert.equal(val.hasGroundTruthLabel, false);
            assert.equal(val.labelColumnName, null);
        });

        test("7. validateCSVHeader handles leading/trailing whitespace in CICIDS2017 headers", () => {
            // Raw CSV columns often have leading spaces like ' Destination Port'
            const paddedHeaders = EXPECTED_70_FEATURES.map(f => `  ${f}  `);
            paddedHeaders.push("  Label  "); // with ground truth column
            const val = validateCSVHeader(paddedHeaders);
            assert.equal(val.isValid, true);
            assert.equal(val.missingFeatures.length, 0);
            assert.equal(val.featureCountFound, 70);
            assert.equal(val.hasGroundTruthLabel, true);
            assert.equal(val.labelColumnName, "Label");
        });

        test("8. validateCSVHeader detects missing required features", () => {
            // Omit Destination Port and Flow Duration
            const partial = EXPECTED_70_FEATURES.filter(f => f !== "Destination Port" && f !== "Flow Duration");
            const val = validateCSVHeader(partial);
            assert.equal(val.isValid, false);
            assert.equal(val.missingFeatures.length, 2);
            assert.ok(val.missingFeatures.includes("Destination Port"));
            assert.ok(val.missingFeatures.includes("Flow Duration"));
            assert.equal(val.featureCountFound, 68);
        });

        test("9. validateCSVHeader identifies extra columns (e.g. constant features dropped during training)", () => {
            const headersWithExtras = [
                ...EXPECTED_70_FEATURES,
                "Bwd PSH Flags",
                "Bwd URG Flags",
                "Arbitrary_Custom_Field",
                "Label"
            ];
            const val = validateCSVHeader(headersWithExtras);
            assert.equal(val.isValid, true);
            assert.equal(val.hasGroundTruthLabel, true);
            assert.equal(val.extraColumns.length, 3);
            assert.ok(val.extraColumns.includes("Bwd PSH Flags"));
            assert.ok(val.extraColumns.includes("Bwd URG Flags"));
            assert.ok(val.extraColumns.includes("Arbitrary_Custom_Field"));
        });
    });

    describe("Feature Extraction, Target Isolation, and Numeric Validation", () => {
        test("10. extractFlowRecords isolates ground-truth Label completely from model inputs", () => {
            const headers = ["Label", ...EXPECTED_70_FEATURES];
            const sampleRow = ["DDoS"];
            EXPECTED_70_FEATURES.forEach((f, i) => sampleRow.push(String(i + 1)));

            const result = extractFlowRecords(headers, [sampleRow], "Label");
            assert.equal(result.records.length, 1);
            assert.equal(result.groundTruth.length, 1);
            assert.equal(result.groundTruth[0], "DDoS");

            // Model record must NOT contain 'Label'
            const record = result.records[0];
            assert.equal(record.Label, undefined);
            assert.equal(record.label, undefined);
            // Verify feature count and sample values
            assert.equal(Object.keys(record).length, 70);
            assert.equal(record["Destination Port"], 1);
            assert.equal(record["Flow Duration"], 2);
            assert.equal(result.rowErrors.length, 0);
        });

        test("11. extractFlowRecords handles null, empty, and infinite values correctly", () => {
            const headers = [...EXPECTED_70_FEATURES];
            const sampleRow = [];
            EXPECTED_70_FEATURES.forEach((f, i) => {
                if (f === "Flow Bytes/s") sampleRow.push("Infinity");
                else if (f === "Flow Packets/s") sampleRow.push("NaN");
                else if (f === "Flow IAT Mean") sampleRow.push("");
                else sampleRow.push(String(10));
            });

            const result = extractFlowRecords(headers, [sampleRow], null);
            assert.equal(result.records.length, 1);
            const record = result.records[0];
            assert.equal(record["Flow Bytes/s"], Infinity);
            assert.equal(record["Flow Packets/s"], null);
            assert.equal(record["Flow IAT Mean"], null);
            assert.equal(result.rowErrors.length, 0);
        });

        test("12. extractFlowRecords flags non-numeric string values as row errors", () => {
            const headers = [...EXPECTED_70_FEATURES];
            const sampleRow = [];
            EXPECTED_70_FEATURES.forEach((f, i) => {
                if (f === "Destination Port") sampleRow.push("INVALID_PORT_STR");
                else sampleRow.push("100");
            });

            const result = extractFlowRecords(headers, [sampleRow], null);
            assert.equal(result.rowErrors.length, 1);
            assert.equal(result.rowErrors[0].rowIndex, 1);
            assert.equal(result.rowErrors[0].column, "Destination Port");
            assert.equal(result.rowErrors[0].value, "INVALID_PORT_STR");
        });
    });

    describe("Sequential Chunk Partitioning", () => {
        test("13. chunkArray partitions array into 500-record chunks with correct indices", () => {
            const items = Array.from({ length: 1250 }, (_, i) => ({ id: i }));
            const chunks = chunkArray(items, 500);

            assert.equal(chunks.length, 3);
            assert.equal(chunks[0].chunkIndex, 0);
            assert.equal(chunks[0].startIndex, 0);
            assert.equal(chunks[0].records.length, 500);

            assert.equal(chunks[1].chunkIndex, 1);
            assert.equal(chunks[1].startIndex, 500);
            assert.equal(chunks[1].records.length, 500);

            assert.equal(chunks[2].chunkIndex, 2);
            assert.equal(chunks[2].startIndex, 1000);
            assert.equal(chunks[2].records.length, 250);

            // Row-order preservation
            assert.equal(chunks[0].records[0].id, 0);
            assert.equal(chunks[0].records[499].id, 499);
            assert.equal(chunks[1].records[0].id, 500);
            assert.equal(chunks[2].records[249].id, 1249);
        });

        test("14. chunkArray handles arrays smaller than chunk size and empty arrays", () => {
            const small = [{ id: 1 }, { id: 2 }];
            const chunksSmall = chunkArray(small, 500);
            assert.equal(chunksSmall.length, 1);
            assert.equal(chunksSmall[0].records.length, 2);

            const empty = chunkArray([], 500);
            assert.equal(empty.length, 0);
        });
    });

    describe("Triage KPI Calculations", () => {
        test("15. calculateTriageKPIs computes counts, rates, and distributions correctly", () => {
            const predictions = [
                { predicted_label: "BENIGN", is_attack: false, confidence: 0.98 },
                { predicted_label: "BENIGN", is_attack: false, confidence: 0.95 },
                { predicted_label: "DDoS", is_attack: true, confidence: 0.88 },
                { predicted_label: "PortScan", is_attack: true, confidence: 0.92 }
            ];

            const kpis = calculateTriageKPIs(4, predictions);
            assert.equal(kpis.totalRows, 4);
            assert.equal(kpis.processedCount, 4);
            assert.equal(kpis.benignCount, 2);
            assert.equal(kpis.attackCount, 2);
            assert.equal(kpis.attackRate, 50.0);
            assert.deepEqual(kpis.classDistribution, { "DDoS": 1, "PortScan": 1 });
            assert.equal(kpis.groundTruthEvaluated, false);
            assert.equal(kpis.groundTruthAccuracy, null);
        });

        test("16. calculateTriageKPIs compares ground truth when available", () => {
            const predictions = [
                { predicted_label: "BENIGN", is_attack: false },
                { predicted_label: "DDoS", is_attack: true },
                { predicted_label: "PortScan", is_attack: true },
                { predicted_label: "BENIGN", is_attack: false } // Misclassified: GT was Bot
            ];
            const groundTruth = ["BENIGN", "DDoS", "PortScan", "Bot"];

            const kpis = calculateTriageKPIs(4, predictions, groundTruth);
            assert.equal(kpis.groundTruthEvaluated, true);
            assert.equal(kpis.groundTruthMatches, 3);
            assert.equal(kpis.groundTruthTotal, 4);
            assert.equal(kpis.groundTruthAccuracy, 75.0);
        });

        test("17. calculateTriageKPIs handles empty and zero state cleanly", () => {
            const kpis = calculateTriageKPIs(10, []);
            assert.equal(kpis.totalRows, 10);
            assert.equal(kpis.processedCount, 0);
            assert.equal(kpis.benignCount, 0);
            assert.equal(kpis.attackCount, 0);
            assert.equal(kpis.attackRate, 0);
            assert.equal(kpis.groundTruthEvaluated, false);
        });
    });

    describe("Enriched CSV Export Generation", () => {
        test("18. generateEnrichedCSV appends 4 audit columns and preserves rows", () => {
            const headers = ["Destination Port", "Flow Duration"];
            const rawRows = [
                ["80", "1000"],
                ["443", "5000"]
            ];
            const predictions = [
                {
                    predicted_label: "BENIGN",
                    is_attack: false,
                    confidence: 0.994,
                    class_probabilities: { "BENIGN": 0.994, "DDoS": 0.006 }
                },
                {
                    predicted_label: "DDoS",
                    is_attack: true,
                    confidence: 0.852,
                    class_probabilities: { "DDoS": 0.852, "PortScan": 0.10, "BENIGN": 0.048 }
                }
            ];

            const csvContent = generateEnrichedCSV(headers, rawRows, predictions, false);
            const lines = csvContent.split("\r\n");

            // Header line
            assert.equal(lines[0], "Destination Port,Flow Duration,Predicted_Label,Is_Attack,Model_Score_Tree_Votes,Top_Alternative_Classes");

            // Row 1
            assert.equal(lines[1], '80,1000,"BENIGN",FALSE,99.40%,"DDoS (0.6%)"');

            // Row 2
            assert.equal(lines[2], '443,5000,"DDoS",TRUE,85.20%,"PortScan (10.0%); BENIGN (4.8%)"');
        });

        test("19. generateEnrichedCSV handles partial triage with UNPROCESSED placeholders", () => {
            const headers = ["Destination Port", "Flow Duration"];
            const rawRows = [
                ["80", "1000"],
                ["22", "3000"]
            ];
            // Only 1 row processed
            const predictions = [
                { predicted_label: "BENIGN", is_attack: false, confidence: 0.95 }
            ];

            const csvContent = generateEnrichedCSV(headers, rawRows, predictions, true);
            const lines = csvContent.split("\r\n");

            assert.equal(lines[1], '80,1000,"BENIGN",FALSE,95.00%,""');
            assert.equal(lines[2], '22,3000,"UNPROCESSED",N/A,N/A,""');
        });
    });

    describe("Illustrative Demonstration Presets", () => {
        test("20. DEMO_PRESETS contains 4 valid scenarios with 70 numeric features", () => {
            const presetKeys = Object.keys(DEMO_PRESETS);
            assert.deepEqual(presetKeys, ["benign_web", "volumetric_ddos", "port_scan", "brute_force"]);

            presetKeys.forEach(key => {
                const preset = DEMO_PRESETS[key];
                assert.ok(preset.name);
                assert.ok(preset.description);
                assert.ok(preset.features);
                // Each defined feature must be numeric
                Object.entries(preset.features).forEach(([feat, val]) => {
                    assert.ok(EXPECTED_70_FEATURES.includes(feat), `Feature ${feat} in preset ${key} not in 70 features`);
                    assert.equal(typeof val, "number", `Feature ${feat} in preset ${key} is not a number`);
                });
            });
        });
    });

    describe("CICIDS2017 Duplicate Header Compatibility (Phase 7.2.2.2)", () => {
        test("21. Duplicate Fwd Header Length renames second occurrence to .1", () => {
            const raw = ["Destination Port", "Fwd Header Length", "Flow Duration", "Fwd Header Length"];
            const normalized = normalizeAndDeduplicateHeaders(raw);
            assert.deepEqual(normalized, [
                "Destination Port",
                "Fwd Header Length",
                "Flow Duration",
                "Fwd Header Length.1"
            ]);
        });

        test("22. Correct mapping of both duplicate columns without overwriting or reuse", () => {
            // Build minimal headers with both duplicate columns
            const customHeaders = ["Destination Port", "Fwd Header Length", "Flow Duration", "Fwd Header Length"];
            const rawRow = ["80", "240", "1000", "480"];

            // extractFlowRecords uses normalizeAndDeduplicateHeaders internally
            const extracted = extractFlowRecords(customHeaders, [rawRow], null);
            assert.equal(extracted.records.length, 1);
            const record = extracted.records[0];

            // Verify both distinct values are retained at their proper mapped feature names
            assert.equal(record["Fwd Header Length"], 240);
            assert.equal(record["Fwd Header Length.1"], 480);
            assert.notEqual(record["Fwd Header Length"], record["Fwd Header Length.1"]);
        });

        test("23. Headers with leading and trailing whitespace normalize and deduplicate cleanly", () => {
            const rawWithSpaces = [
                "  Destination Port  ",
                "  Fwd Header Length  ",
                " Flow Duration\t",
                "\tFwd Header Length "
            ];
            const normalized = normalizeAndDeduplicateHeaders(rawWithSpaces);
            assert.deepEqual(normalized, [
                "Destination Port",
                "Fwd Header Length",
                "Flow Duration",
                "Fwd Header Length.1"
            ]);
        });

        test("24. Three or more occurrences of the same header receive sequential suffixes", () => {
            const triple = ["HeaderX", "HeaderX", "HeaderX", "HeaderX"];
            const normalized = normalizeAndDeduplicateHeaders(triple);
            assert.deepEqual(normalized, ["HeaderX", "HeaderX.1", "HeaderX.2", "HeaderX.3"]);
        });

        test("25. Existing literal suffix collisions are avoided without overwriting", () => {
            // Scenario A: Feature, Feature.1, Feature -> should yield Feature, Feature.1, Feature.2
            const collisionA = ["Feature", "Feature.1", "Feature"];
            const normA = normalizeAndDeduplicateHeaders(collisionA);
            assert.deepEqual(normA, ["Feature", "Feature.1", "Feature.2"]);

            // Scenario B: Feature.1 first, then Feature, then Feature -> Feature.1, Feature, Feature.2
            const collisionB = ["Feature.1", "Feature", "Feature"];
            const normB = normalizeAndDeduplicateHeaders(collisionB);
            assert.deepEqual(normB, ["Feature.1", "Feature", "Feature.2"]);

            // Scenario C: Feature, Feature.2, Feature, Feature -> Feature, Feature.2, Feature.1, Feature.3
            const collisionC = ["Feature", "Feature.2", "Feature", "Feature"];
            const normC = normalizeAndDeduplicateHeaders(collisionC);
            assert.deepEqual(normC, ["Feature", "Feature.2", "Feature.1", "Feature.3"]);
        });

        test("26. Representative raw CICIDS2017 header passes full 70-feature validation", () => {
            // Representative CICIDS2017 raw header: has duplicate 'Fwd Header Length' at 34 and 55,
            // 8 constant features dropped during training, and target 'Label'
            const raw79Headers = [
                " Destination Port", " Flow Duration", " Total Fwd Packets", " Total Backward Packets",
                "Total Length of Fwd Packets", " Total Length of Bwd Packets", " Fwd Packet Length Max",
                " Fwd Packet Length Min", " Fwd Packet Length Mean", " Fwd Packet Length Std",
                "Bwd Packet Length Max", " Bwd Packet Length Min", " Bwd Packet Length Mean", " Bwd Packet Length Std",
                "Flow Bytes/s", " Flow Packets/s", " Flow IAT Mean", " Flow IAT Std", " Flow IAT Max", " Flow IAT Min",
                "Fwd IAT Total", " Fwd IAT Mean", " Fwd IAT Std", " Fwd IAT Max", " Fwd IAT Min",
                "Bwd IAT Total", " Bwd IAT Mean", " Bwd IAT Std", " Bwd IAT Max", " Bwd IAT Min",
                "Fwd PSH Flags", " Bwd PSH Flags", " Fwd URG Flags", " Bwd URG Flags",
                " Fwd Header Length", " Bwd Header Length", "Fwd Packets/s", " Bwd Packets/s",
                " Min Packet Length", " Max Packet Length", " Packet Length Mean", " Packet Length Std",
                " Packet Length Variance", "FIN Flag Count", " SYN Flag Count", " RST Flag Count",
                " PSH Flag Count", " ACK Flag Count", " URG Flag Count", " CWE Flag Count",
                " ECE Flag Count", " Down/Up Ratio", " Average Packet Size", " Avg Fwd Segment Size",
                " Avg Bwd Segment Size", " Fwd Header Length", "Fwd Avg Bytes/Bulk", " Fwd Avg Packets/Bulk",
                " Fwd Avg Bulk Rate", " Bwd Avg Bytes/Bulk", " Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
                "Subflow Fwd Packets", " Subflow Fwd Bytes", " Subflow Bwd Packets", " Subflow Bwd Bytes",
                "Init_Win_bytes_forward", " Init_Win_bytes_backward", " act_data_pkt_fwd",
                " min_seg_size_forward", "Active Mean", " Active Std", " Active Max", " Active Min",
                "Idle Mean", " Idle Std", " Idle Max", " Idle Min", " Label"
            ];

            assert.equal(raw79Headers.length, 79);

            const val = validateCSVHeader(raw79Headers);
            assert.equal(val.isValid, true);
            assert.equal(val.missingFeatures.length, 0);
            assert.equal(val.featureCountFound, 70);
            assert.equal(val.hasGroundTruthLabel, true);
            assert.equal(val.labelColumnName, "Label");
            assert.equal(val.extraColumns.length, 8); // 8 dropped constant features
        });

        test("27. Correct inference payload construction from raw CICIDS2017 header", () => {
            // Build a dummy row with 79 values (indices 0..78)
            const raw79Headers = [
                " Destination Port", " Flow Duration", " Total Fwd Packets", " Total Backward Packets",
                "Total Length of Fwd Packets", " Total Length of Bwd Packets", " Fwd Packet Length Max",
                " Fwd Packet Length Min", " Fwd Packet Length Mean", " Fwd Packet Length Std",
                "Bwd Packet Length Max", " Bwd Packet Length Min", " Bwd Packet Length Mean", " Bwd Packet Length Std",
                "Flow Bytes/s", " Flow Packets/s", " Flow IAT Mean", " Flow IAT Std", " Flow IAT Max", " Flow IAT Min",
                "Fwd IAT Total", " Fwd IAT Mean", " Fwd IAT Std", " Fwd IAT Max", " Fwd IAT Min",
                "Bwd IAT Total", " Bwd IAT Mean", " Bwd IAT Std", " Bwd IAT Max", " Bwd IAT Min",
                "Fwd PSH Flags", " Bwd PSH Flags", " Fwd URG Flags", " Bwd URG Flags",
                " Fwd Header Length", " Bwd Header Length", "Fwd Packets/s", " Bwd Packets/s",
                " Min Packet Length", " Max Packet Length", " Packet Length Mean", " Packet Length Std",
                " Packet Length Variance", "FIN Flag Count", " SYN Flag Count", " RST Flag Count",
                " PSH Flag Count", " ACK Flag Count", " URG Flag Count", " CWE Flag Count",
                " ECE Flag Count", " Down/Up Ratio", " Average Packet Size", " Avg Fwd Segment Size",
                " Avg Bwd Segment Size", " Fwd Header Length", "Fwd Avg Bytes/Bulk", " Fwd Avg Packets/Bulk",
                " Fwd Avg Bulk Rate", " Bwd Avg Bytes/Bulk", " Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
                "Subflow Fwd Packets", " Subflow Fwd Bytes", " Subflow Bwd Packets", " Subflow Bwd Bytes",
                "Init_Win_bytes_forward", " Init_Win_bytes_backward", " act_data_pkt_fwd",
                " min_seg_size_forward", "Active Mean", " Active Std", " Active Max", " Active Min",
                "Idle Mean", " Idle Std", " Idle Max", " Idle Min", " Label"
            ];

            const sampleRow = raw79Headers.map((_, i) => String(i * 10));
            sampleRow[78] = "DDoS"; // Ground truth label at column 78
            sampleRow[34] = "340";  // First Fwd Header Length at column 34
            sampleRow[55] = "550";  // Second Fwd Header Length at column 55

            const extracted = extractFlowRecords(raw79Headers, [sampleRow], "Label");
            assert.equal(extracted.records.length, 1);
            const record = extracted.records[0];

            // 70 model features must be present
            assert.equal(Object.keys(record).length, 70);
            assert.equal(record["Fwd Header Length"], 340);
            assert.equal(record["Fwd Header Length.1"], 550);
            assert.equal(extracted.rowErrors.length, 0);

            // Ground truth must be isolated
            assert.equal(extracted.groundTruth[0], "DDoS");
            assert.equal(record.Label, undefined);
            assert.equal(record.label, undefined);
        });

        test("28. Ground-truth Label completely excluded from inference record", () => {
            const customHeaders = ["Label", " Destination Port", "Fwd Header Length", "Fwd Header Length"];
            const rawRow = ["BENIGN", "443", "100", "200"];
            const extracted = extractFlowRecords(customHeaders, [rawRow], "Label");

            assert.equal(extracted.records.length, 1);
            const record = extracted.records[0];
            assert.ok(!("Label" in record));
            assert.ok(!("label" in record));
            assert.equal(extracted.groundTruth[0], "BENIGN");
        });

        test("29. Regression test: idempotent on pre-normalized headers", () => {
            const alreadyNorm = [...EXPECTED_70_FEATURES];
            const result = normalizeAndDeduplicateHeaders(alreadyNorm);
            assert.deepEqual(result, EXPECTED_70_FEATURES);
        });
    });
});
