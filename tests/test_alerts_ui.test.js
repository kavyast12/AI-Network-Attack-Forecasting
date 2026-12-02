/**
 * Unit Tests for Alerts & Notifications Frontend Controller (Phase 7.5.3)
 *
 * Verifies:
 * 1. Module exports of pure helper functions and controller class.
 * 2. XSS sanitization (escapeHTML).
 * 3. Timestamp and score formatters (formatTimestamp, formatScorePercent).
 * 4. Severity badge HTML generation (CRITICAL red, WARNING amber, INFO cyan).
 * 5. Subsystem badge and status badge HTML generation.
 * 6. Pagination slice calculation and boundary handling (calculatePaginationSlice).
 * 7. Client-side search filtering across title, description, attack type, subsystem, alert ID, and session ID.
 * 8. KPI summary metrics parser (parseAlertsSummary).
 * 9. Alert item HTML card generation:
 *    - Critical severity visual distinction (border and badge)
 *    - Unread indicator dot and unread class
 *    - Score candor: Strictly "Decision Score (Tree Votes)" and frozen theta = 0.12
 *    - Temporal lookahead horizon: "W(t+1) Lookahead" (not observed attack)
 *    - Detection threat description: "Observed Flow Threat"
 * 10. AlertsController default state initialization in headless environment.
 *
 * Uses Node.js native test runner (node:test) and assert (node:assert).
 */

const { test, describe, beforeEach } = require("node:test");
const assert = require("node:assert");

// Minimal mock element for headless testing
function createMockElement(id) {
    const listeners = {};
    return {
        id,
        className: "",
        textContent: "",
        innerHTML: "",
        value: "",
        disabled: false,
        dataset: {},
        classList: {
            _classes: new Set(),
            add(c) { this._classes.add(c); },
            remove(c) { this._classes.delete(c); },
            contains(c) { return this._classes.has(c); }
        },
        style: {},
        addEventListener(evt, fn) {
            if (!listeners[evt]) listeners[evt] = [];
            listeners[evt].push(fn);
        },
        click() {
            if (listeners["click"]) listeners["click"].forEach(fn => fn({ target: this }));
        },
        setAttribute: () => {},
        getAttribute: () => null,
        closest: () => null,
        focus: () => {}
    };
}

let mockElements = {};
const documentListeners = {};

global.document = {
    addEventListener(evt, fn) {
        if (!documentListeners[evt]) documentListeners[evt] = [];
        documentListeners[evt].push(fn);
    },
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

const alertsModule = require("../frontend/static/js/alerts.js");
const {
    escapeHTML,
    formatTimestamp,
    formatScorePercent,
    formatAlertThreshold,
    getSeverityBadgeHTML,
    getSubsystemBadgeHTML,
    getStatusBadgeHTML,
    calculatePaginationSlice,
    filterAlertsClientSide,
    parseAlertsSummary,
    renderAlertItemHTML,
    AlertsController
} = alertsModule;

describe("Phase 7.5.3 Alerts Frontend Unit Tests", () => {
    beforeEach(() => {
        mockElements = {};
    });

    describe("1. Module Exports & Contract", () => {
        test("all required pure functions and controller class are exported", () => {
            assert.strictEqual(typeof escapeHTML, "function");
            assert.strictEqual(typeof formatTimestamp, "function");
            assert.strictEqual(typeof formatScorePercent, "function");
            assert.strictEqual(typeof formatAlertThreshold, "function");
            assert.strictEqual(typeof getSeverityBadgeHTML, "function");
            assert.strictEqual(typeof getSubsystemBadgeHTML, "function");
            assert.strictEqual(typeof getStatusBadgeHTML, "function");
            assert.strictEqual(typeof calculatePaginationSlice, "function");
            assert.strictEqual(typeof filterAlertsClientSide, "function");
            assert.strictEqual(typeof parseAlertsSummary, "function");
            assert.strictEqual(typeof renderAlertItemHTML, "function");
            assert.strictEqual(typeof AlertsController, "function");
        });
    });

    describe("2. XSS Sanitization (escapeHTML)", () => {
        test("escapes HTML special characters properly", () => {
            const raw = '<script>alert("xss & threats")</script>';
            const escaped = escapeHTML(raw);
            assert.strictEqual(escaped.includes("<"), false);
            assert.strictEqual(escaped.includes(">"), false);
            assert.strictEqual(escaped.includes('"'), false);
            assert.strictEqual(escaped, "&lt;script&gt;alert(&quot;xss &amp; threats&quot;)&lt;/script&gt;");
        });

        test("escapes single quotes correctly", () => {
            assert.strictEqual(escapeHTML("DDoS 'LOIC' Attack"), "DDoS &#039;LOIC&#039; Attack");
        });

        test("handles null, undefined, and non-string inputs safely", () => {
            assert.strictEqual(escapeHTML(null), "");
            assert.strictEqual(escapeHTML(undefined), "");
            assert.strictEqual(escapeHTML(12345), "12345");
            assert.strictEqual(escapeHTML(0), "0");
        });
    });

    describe("3. Formatters (formatTimestamp, formatScorePercent)", () => {
        test("formatTimestamp cleans ISO strings and handles invalid formats", () => {
            assert.strictEqual(formatTimestamp("2026-11-24T14:30:00.123456"), "2026-11-24 14:30:00");
            assert.strictEqual(formatTimestamp("2026-11-24T18:00:00"), "2026-11-24 18:00:00");
            assert.strictEqual(formatTimestamp(null), "--");
            assert.strictEqual(formatTimestamp(""), "--");
        });

        test("formatScorePercent formats float scores with two decimal precision", () => {
            assert.strictEqual(formatScorePercent(0.12), "12.00%");
            assert.strictEqual(formatScorePercent(0.35), "35.00%");
            assert.strictEqual(formatScorePercent(0.0), "0.00%");
            assert.strictEqual(formatScorePercent(1.0), "100.00%");
            assert.strictEqual(formatScorePercent(0.8542), "85.42%");
        });

        test("formatScorePercent returns fallback on invalid values", () => {
            assert.strictEqual(formatScorePercent(null), "--");
            assert.strictEqual(formatScorePercent(undefined), "--");
            assert.strictEqual(formatScorePercent("not-a-number"), "--");
        });

        test("formatAlertThreshold displays subsystem-specific operational thresholds accurately", () => {
            // Forecasting alerts MUST display frozen threshold theta = 0.12
            assert.strictEqual(
                formatAlertThreshold({ source_subsystem: "FORECASTING" }),
                "\u03B8 = 0.12 (Frozen Operational Threshold)"
            );
            assert.strictEqual(
                formatAlertThreshold({ source_subsystem: "forecasting" }),
                "\u03B8 = 0.12 (Frozen Operational Threshold)"
            );

            // Detection alerts MUST NOT display theta = 0.12, but Multiclass Flow Classification
            assert.strictEqual(
                formatAlertThreshold({ source_subsystem: "DETECTION" }),
                "N/A (Multiclass Flow Classification)"
            );
            assert.strictEqual(
                formatAlertThreshold({ source_subsystem: "detection" }),
                "N/A (Multiclass Flow Classification)"
            );

            // System or missing subsystem fallbacks
            assert.strictEqual(formatAlertThreshold({ source_subsystem: "SYSTEM" }), "N/A");
            assert.strictEqual(formatAlertThreshold({}), "N/A");
            assert.strictEqual(formatAlertThreshold(null), "N/A");
            assert.strictEqual(formatAlertThreshold(undefined), "N/A");
        });
    });

    describe("4. Badge HTML Generation", () => {
        test("getSeverityBadgeHTML generates correct semantic classes", () => {
            const crit = getSeverityBadgeHTML("CRITICAL");
            assert.ok(crit.includes("severity-badge critical"));
            assert.ok(crit.includes("CRITICAL"));

            const warn = getSeverityBadgeHTML("WARNING");
            assert.ok(warn.includes("severity-badge warning"));
            assert.ok(warn.includes("WARNING"));

            const info = getSeverityBadgeHTML("INFO");
            assert.ok(info.includes("severity-badge info"));
            assert.ok(info.includes("INFO"));

            // Default fallback
            assert.ok(getSeverityBadgeHTML(null).includes("severity-badge info"));
        });

        test("getSubsystemBadgeHTML generates valid subsystem pill markup", () => {
            const det = getSubsystemBadgeHTML("DETECTION");
            assert.ok(det.includes("subsystem-pill"));
            assert.ok(det.includes("DETECTION"));

            const fc = getSubsystemBadgeHTML("FORECASTING");
            assert.ok(fc.includes("subsystem-pill"));
            assert.ok(fc.includes("FORECASTING"));

            const sys = getSubsystemBadgeHTML("SYSTEM");
            assert.ok(sys.includes("subsystem-pill"));
            assert.ok(sys.includes("SYSTEM"));
        });

        test("getStatusBadgeHTML generates read and resolution pills", () => {
            const unreadActive = getStatusBadgeHTML(0, 0);
            assert.ok(unreadActive.includes("Unread"));
            assert.ok(unreadActive.includes("Active"));

            const readResolved = getStatusBadgeHTML(1, 1);
            assert.ok(readResolved.includes("Read"));
            assert.ok(readResolved.includes("Resolved"));
        });
    });

    describe("5. Pagination Slicing (calculatePaginationSlice)", () => {
        test("calculates start and end indexes accurately for normal pages", () => {
            const slice1 = calculatePaginationSlice(1, 20, 55);
            assert.strictEqual(slice1.page, 1);
            assert.strictEqual(slice1.pageSize, 20);
            assert.strictEqual(slice1.totalRecords, 55);
            assert.strictEqual(slice1.totalPages, 3);
            assert.strictEqual(slice1.startIndex, 1);
            assert.strictEqual(slice1.endIndex, 20);

            const slice2 = calculatePaginationSlice(2, 20, 55);
            assert.strictEqual(slice2.startIndex, 21);
            assert.strictEqual(slice2.endIndex, 40);

            const slice3 = calculatePaginationSlice(3, 20, 55);
            assert.strictEqual(slice3.startIndex, 41);
            assert.strictEqual(slice3.endIndex, 55);
        });

        test("handles zero records boundary condition", () => {
            const slice = calculatePaginationSlice(1, 20, 0);
            assert.strictEqual(slice.totalPages, 1);
            assert.strictEqual(slice.startIndex, 0);
            assert.strictEqual(slice.endIndex, 0);
        });

        test("clamps invalid or negative page numbers safely", () => {
            const slice = calculatePaginationSlice(-5, 10, 25);
            assert.strictEqual(slice.page, 1);
            assert.strictEqual(slice.startIndex, 1);
            assert.strictEqual(slice.endIndex, 10);
        });
    });

    describe("6. Client-Side Search Filtering (filterAlertsClientSide)", () => {
        const sampleAlerts = [
            {
                alert_id: "alt_det_30f40ce782c5",
                title: "Flow Threat Identified: PortScan",
                description: "Detection engine identified 15 malicious flows classified as PortScan.",
                attack_type: "PortScan",
                source_subsystem: "DETECTION",
                session_id: "det_sess_1001"
            },
            {
                alert_id: "alt_det_8a7d2b1f09c3",
                title: "Critical Infiltration Attack",
                description: "Flow classification flagged severe Infiltration event.",
                attack_type: "Infiltration",
                source_subsystem: "DETECTION",
                session_id: "det_sess_1002"
            },
            {
                alert_id: "alt_fc_c8c6c5ea3bdf",
                title: "Temporal Threat Lookahead: 3 Sustained Windows",
                description: "Consecutive 60s windows forecasted model decision score >= 0.12.",
                attack_type: "DDoS",
                source_subsystem: "FORECASTING",
                session_id: "fc_sess_2001"
            }
        ];

        test("returns all items when search term is empty or whitespace", () => {
            assert.strictEqual(filterAlertsClientSide(sampleAlerts, "").length, 3);
            assert.strictEqual(filterAlertsClientSide(sampleAlerts, "   ").length, 3);
            assert.strictEqual(filterAlertsClientSide(sampleAlerts, null).length, 3);
        });

        test("filters by attack type keyword case-insensitively", () => {
            const result = filterAlertsClientSide(sampleAlerts, "portscan");
            assert.strictEqual(result.length, 1);
            assert.strictEqual(result[0].alert_id, "alt_det_30f40ce782c5");
        });

        test("filters by subsystem", () => {
            const result = filterAlertsClientSide(sampleAlerts, "forecasting");
            assert.strictEqual(result.length, 1);
            assert.strictEqual(result[0].alert_id, "alt_fc_c8c6c5ea3bdf");
        });

        test("filters by alert_id or session_id", () => {
            const resAlertId = filterAlertsClientSide(sampleAlerts, "8a7d2b1f09c3");
            assert.strictEqual(resAlertId.length, 1);
            assert.strictEqual(resAlertId[0].attack_type, "Infiltration");

            const resSessId = filterAlertsClientSide(sampleAlerts, "fc_sess_2001");
            assert.strictEqual(resSessId.length, 1);
        });

        test("returns empty array when no records match query", () => {
            const result = filterAlertsClientSide(sampleAlerts, "nonexistent-query-12345");
            assert.strictEqual(result.length, 0);
        });
    });

    describe("7. KPI Summary Metrics Parser (parseAlertsSummary)", () => {
        test("parses summary metrics correctly from unread counts API payload", () => {
            const unreadCounts = {
                unread_count: 5,
                critical_unread: 2,
                warning_unread: 3,
                info_unread: 0
            };
            const summary = parseAlertsSummary([], unreadCounts, 18);
            assert.strictEqual(summary.totalAlerts, 18);
            assert.strictEqual(summary.unreadAlerts, 5);
            assert.strictEqual(summary.criticalAlerts, 2);
            assert.strictEqual(summary.warningAlerts, 3);
        });

        test("falls back to calculating from records array if unreadCounts is missing", () => {
            const records = [
                { severity: "CRITICAL", is_read: 0 },
                { severity: "WARNING", is_read: 0 },
                { severity: "CRITICAL", is_read: 1 },
                { severity: "INFO", is_read: 1 }
            ];
            const summary = parseAlertsSummary(records, null);
            assert.strictEqual(summary.totalAlerts, 4);
            assert.strictEqual(summary.unreadAlerts, 2);
            assert.strictEqual(summary.criticalAlerts, 2);
            assert.strictEqual(summary.warningAlerts, 1);
        });
    });

    describe("8. Alert Item Card Markup & Score Candor (renderAlertItemHTML)", () => {
        test("renders critical detection threat with distinct styling and observed threat note", () => {
            const alert = {
                id: 1,
                alert_id: "alt_det_30f40ce782c5",
                timestamp: "2026-11-24T14:30:00",
                source_subsystem: "DETECTION",
                severity: "CRITICAL",
                title: "Multiple Infiltration Flows Detected",
                description: "5 flows identified as Infiltration threats.",
                attack_type: "Infiltration",
                session_id: "det_sess_1001",
                is_read: 0,
                resolved: 0
            };

            const html = renderAlertItemHTML(alert);
            assert.ok(html.includes("alert-item-card critical unread"), "Should have critical and unread classes");
            assert.ok(html.includes("severity-badge critical"), "Should include critical badge");
            assert.ok(html.includes("unread-indicator-dot critical"), "Should include unread indicator dot");
            assert.ok(html.includes("subsystem-pill"), "Should include subsystem pill");
            assert.ok(html.includes("Observed Flow Threat"), "Should describe detection as observed flow threat");
            assert.ok(html.includes("Multiple Infiltration Flows Detected"), "Should include title");
            assert.ok(html.includes("btn-mark-read"), "Unread alert should have mark read button");
        });

        test("renders forecasting lookahead alert with score candor and lookahead wording", () => {
            const alert = {
                id: 2,
                alert_id: "alt_fc_c8c6c5ea3bdf",
                timestamp: "2026-11-24T15:00:00",
                source_subsystem: "FORECASTING",
                severity: "WARNING",
                title: "Temporal Lookahead Alert: 60-Second Window",
                description: "Next-window forecast exceeded decision threshold.",
                attack_type: "DDoS",
                session_id: "fc_sess_2001",
                model_decision_score: 0.285,
                threshold: 0.12,
                is_read: 1,
                resolved: 0
            };

            const html = renderAlertItemHTML(alert);
            assert.ok(html.includes("alert-item-card warning"), "Should have warning class");
            assert.ok(!html.includes("unread-indicator-dot"), "Read alert should not have unread dot");

            // Strict score candor verification:
            assert.ok(
                html.includes("Decision Score (Tree Votes)"),
                "Forecasting alert MUST describe score as Decision Score (Tree Votes)"
            );
            assert.ok(
                html.includes("28.50%"),
                "Should format 0.285 as 28.50%"
            );
            assert.ok(
                html.includes("&theta;=0.12"),
                "Should include frozen threshold theta = 0.12"
            );
            assert.ok(
                html.includes("Horizon: W(t+1) Lookahead"),
                "Should clearly specify lookahead horizon W(t+1)"
            );

            // Must NOT contain uncalibrated probability or risk percentage claims
            assert.ok(!html.toLowerCase().includes("calibrated probability"), "Must not claim calibrated probability");
            assert.ok(!html.toLowerCase().includes("risk probability"), "Must not claim risk probability");
        });
    });

    describe("9. AlertsController State Initialization", () => {
        test("initializes with default state", () => {
            const controller = new AlertsController();
            assert.strictEqual(controller.page, 1);
            assert.strictEqual(controller.limit, 20);
            assert.strictEqual(controller.status, "ALL");
            assert.strictEqual(controller.severity, "ALL");
            assert.strictEqual(controller.subsystem, "ALL");
            assert.strictEqual(controller.searchTerm, "");
            assert.strictEqual(controller.totalRecords, 0);
            assert.strictEqual(controller.totalPages, 1);
            assert.strictEqual(controller.unreadCount, 0);
            assert.deepStrictEqual(controller.records, []);
            assert.strictEqual(controller.selectedAlert, null);
            assert.strictEqual(controller.alertToDelete, null);
        });
    });

    describe("10. Alert Detail Modal & Close Button Behavior", () => {
        function createInitializedController() {
            const controller = new AlertsController();
            controller.loadSummaryMetrics = () => Promise.resolve();
            controller.loadAlerts = () => Promise.resolve();
            controller.init();
            return controller;
        }

        test("openDetailModal accurately displays threshold and score for DETECTION alerts", () => {
            const controller = createInitializedController();

            const detectionAlert = {
                id: 1,
                alert_id: "alt_det_00000001",
                source_subsystem: "DETECTION",
                severity: "CRITICAL",
                title: "Observed Threat: DDoS Flow",
                description: "5 malicious flows detected.",
                attack_type: "DDoS",
                session_id: "det_sess_1001",
                alert_type: "MALICIOUS_FLOW_DETECTED",
                model_decision_score: null,
                is_read: 0,
                resolved: 0
            };

            controller.openDetailModal(detectionAlert);

            assert.strictEqual(controller.selectedAlert, detectionAlert);
            assert.strictEqual(controller.elDetailModal.style.display, "flex");

            // Threshold MUST be N/A (Multiclass Flow Classification) - NOT 0.12!
            const thEl = document.getElementById("detail-modal-threshold");
            assert.strictEqual(thEl.textContent, "N/A (Multiclass Flow Classification)");

            // Score MUST be N/A (Flow Classification)
            const scoreEl = document.getElementById("detail-modal-score");
            assert.strictEqual(scoreEl.textContent, "N/A (Flow Classification)");
        });

        test("openDetailModal accurately displays threshold and score for FORECASTING alerts", () => {
            const controller = createInitializedController();

            const forecastingAlert = {
                id: 2,
                alert_id: "alt_fc_00000002",
                source_subsystem: "FORECASTING",
                severity: "WARNING",
                title: "Temporal Lookahead Alert: 60-Second Window",
                description: "Next-window forecast exceeded decision threshold.",
                attack_type: "DDoS",
                session_id: "fc_sess_2001",
                alert_type: "POSITIVE_FORECAST_WINDOW",
                model_decision_score: 0.285,
                threshold: 0.12,
                is_read: 0,
                resolved: 0
            };

            controller.openDetailModal(forecastingAlert);

            assert.strictEqual(controller.selectedAlert, forecastingAlert);
            assert.strictEqual(controller.elDetailModal.style.display, "flex");

            // Threshold MUST display frozen 0.12
            const thEl = document.getElementById("detail-modal-threshold");
            assert.strictEqual(thEl.textContent, "\u03B8 = 0.12 (Frozen Operational Threshold)");

            // Score MUST display percentage and uncalibrated tree votes
            const scoreEl = document.getElementById("detail-modal-score");
            assert.strictEqual(scoreEl.textContent, "28.50% (Uncalibrated RF Tree Votes)");
        });

        test("closeDetailModal hides modal and resets selectedAlert", () => {
            const controller = createInitializedController();

            controller.openDetailModal({ id: 1, source_subsystem: "DETECTION" });
            assert.strictEqual(controller.elDetailModal.style.display, "flex");

            controller.closeDetailModal();
            assert.strictEqual(controller.elDetailModal.style.display, "none");
            assert.strictEqual(controller.selectedAlert, null);
        });

        test("modal close buttons (btn-modal-close-x and btn-modal-close) close the detail modal", () => {
            const controller = createInitializedController();

            const closeXBtn = document.getElementById("btn-modal-close-x");
            const closeFooterBtn = document.getElementById("btn-modal-close");

            // 1. Close via top-right 'x' button
            controller.openDetailModal({ id: 1, source_subsystem: "FORECASTING" });
            assert.strictEqual(controller.elDetailModal.style.display, "flex");
            closeXBtn.click();
            assert.strictEqual(controller.elDetailModal.style.display, "none");

            // 2. Close via footer button
            controller.openDetailModal({ id: 2, source_subsystem: "DETECTION" });
            assert.strictEqual(controller.elDetailModal.style.display, "flex");
            closeFooterBtn.click();
            assert.strictEqual(controller.elDetailModal.style.display, "none");
        });

        test("delete modal close buttons close the delete modal", () => {
            const controller = createInitializedController();

            const deleteCloseX = document.getElementById("btn-close-delete-modal-x");
            const cancelBtn = document.getElementById("btn-cancel-delete-alert");

            // 1. Close via top-right 'x' button
            controller.openDeleteModal("alt_del_99");
            assert.strictEqual(controller.elDeleteModal.style.display, "flex");
            deleteCloseX.click();
            assert.strictEqual(controller.elDeleteModal.style.display, "none");

            // 2. Close via Cancel button
            controller.openDeleteModal("alt_del_100");
            assert.strictEqual(controller.elDeleteModal.style.display, "flex");
            cancelBtn.click();
            assert.strictEqual(controller.elDeleteModal.style.display, "none");
        });

        test("Escape key closes both detail and delete modals", () => {
            const controller = createInitializedController();

            controller.openDetailModal({ id: 1 });
            controller.openDeleteModal("alt_del_2");
            assert.strictEqual(controller.elDetailModal.style.display, "flex");
            assert.strictEqual(controller.elDeleteModal.style.display, "flex");

            if (documentListeners["keydown"]) {
                documentListeners["keydown"].forEach(fn => fn({ key: "Escape" }));
            }

            assert.strictEqual(controller.elDetailModal.style.display, "none");
            assert.strictEqual(controller.elDeleteModal.style.display, "none");
        });
    });
});
