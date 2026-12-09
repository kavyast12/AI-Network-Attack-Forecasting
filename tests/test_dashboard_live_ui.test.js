/**
 * Unit Tests for Live Wi-Fi Monitoring Dashboard UI Logic (Task 5C).
 * Tests start/stop controls, duplicate-click prevention, adaptive polling,
 * warming_up / active / gap_reset / unavailable forecasting states, error banners,
 * alert rendering, and XSS sanitization.
 * Uses Node.js native test runner (node:test) and assert (node:assert).
 */

const { test, describe, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert");

function createMockElement(id) {
    return {
        id,
        className: "",
        textContent: "",
        innerHTML: "",
        disabled: false,
        classList: {
            _classes: new Set(),
            add(c) { this._classes.add(c); },
            remove(c) { this._classes.delete(c); },
            contains(c) { return this._classes.has(c); }
        },
        style: {},
        addEventListener: () => {}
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
    }
};

const dashboard = require("../frontend/static/js/dashboard.js");

const LIVE_ELEMENT_IDS = [
    "live-state-badge", "live-state-dot", "live-state-text", "live-adapter-info",
    "live-start-btn", "live-stop-btn", "live-error-banner",
    "live-packets-captured", "live-packets-processed", "live-packets-dropped",
    "live-flows-completed", "live-flows-scored", "live-attacks-detected",
    "live-benign-flows", "live-attack-rate",
    "live-det-status-badge", "live-det-latest-label", "live-det-latest-confidence",
    "live-det-distribution", "live-det-recent-list",
    "live-fc-state-badge", "live-fc-warmup-count", "live-fc-step-1", "live-fc-step-2", "live-fc-step-3",
    "live-fc-reason", "live-fc-predicted-status", "live-fc-risk-score", "live-fc-threshold",
    "live-fc-target-window", "live-alerts-feed",
    "kpi-total-flows", "kpi-attacks-detected", "kpi-forecasted-windows", "kpi-risk-level",
    "activity-count-badge", "attack-chart-empty", "trend-chart-empty"
];

describe("Live Wi-Fi Monitoring Dashboard UI (Task 5C)", () => {

    beforeEach(() => {
        mockElements = {};
        LIVE_ELEMENT_IDS.forEach(id => {
            mockElements[id] = createMockElement(id);
        });
        dashboard.stopLivePolling();
    });

    afterEach(() => {
        dashboard.stopLivePolling();
        delete global.fetch;
    });

    test("1. Idle & Warming-Up state renders counters without fabricating forecasts", () => {
        dashboard.applyLiveStatus({
            session_state: "running",
            interface: {
                friendly_name: "Wi-Fi",
                description: "Realtek RTL8852BE WiFi 6",
                link_type_name: "DLT_EN10MB (Ethernet)"
            },
            counters: {
                packets_captured: 120,
                packets_processed: 118,
                packets_dropped_queue: 0,
                flows_completed: 14,
                flows_scored: 14,
                attacks_detected: 1,
                benign_flows: 13,
                attack_rate: 7.14
            },
            detection: {
                model_ready: true,
                class_distribution: { BENIGN: 13, PortScan: 1 },
                latest_results: [
                    { predicted_label: "BENIGN", is_attack: false, confidence: 0.99, dst_port: 443, termination_reason: "tcp_fin" },
                    { predicted_label: "PortScan", is_attack: true, confidence: 0.91, dst_port: 22, termination_reason: "tcp_rst" }
                ]
            },
            forecasting: {
                state: "warming_up",
                applied_threshold: 0.12,
                reason: "Warming up: 2/3 consecutive 60s windows collected.",
                latest_forecast: null,
                window_status: { consecutive_valid_windows: 2, windows_needed: 1 }
            }
        });

        assert.equal(mockElements["live-state-text"].textContent, "RUNNING");
        assert.equal(mockElements["live-state-badge"].className, "live-state-badge running");
        assert.equal(mockElements["live-start-btn"].disabled, true);
        assert.equal(mockElements["live-stop-btn"].disabled, false);
        assert.ok(mockElements["live-adapter-info"].textContent.includes("Wi-Fi"));
        assert.equal(mockElements["live-packets-captured"].textContent, "120");
        assert.equal(mockElements["live-attacks-detected"].textContent, "1");
        assert.equal(mockElements["live-attack-rate"].textContent, "7.14%");

        // Detection updated accurately
        assert.equal(mockElements["live-det-latest-label"].textContent, "PortScan");
        assert.ok(mockElements["live-det-latest-confidence"].textContent.includes("91.0%"));
        assert.ok(mockElements["live-det-distribution"].innerHTML.includes("PortScan: 1"));

        // Forecasting must remain honest during warm-up
        assert.equal(mockElements["live-fc-state-badge"].textContent, "WARMING_UP");
        assert.equal(mockElements["live-fc-warmup-count"].textContent, "2 / 3 windows (60s each)");
        assert.equal(mockElements["live-fc-step-1"].className, "live-warmup-step filled");
        assert.equal(mockElements["live-fc-step-2"].className, "live-warmup-step filled");
        assert.equal(mockElements["live-fc-step-3"].className, "live-warmup-step");
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "Awaiting 3 consecutive windows");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "--");
        assert.equal(mockElements["live-fc-target-window"].textContent, "--");

        // Active polling started cleanly
        assert.equal(dashboard.isLivePollingActive(), true);
    });

    test("2. Active forecasting displays score, threshold 0.12, and target W(t+1) bounds", () => {
        dashboard.applyLiveStatus({
            session_state: "running",
            counters: { packets_captured: 500, packets_processed: 500, flows_completed: 40, flows_scored: 40, benign_flows: 40, attacks_detected: 0, attack_rate: 0.0 },
            detection: { model_ready: true, class_distribution: { BENIGN: 40 }, latest_results: [] },
            forecasting: {
                state: "active",
                applied_threshold: 0.12,
                reason: "Active: 1-minute lookahead prediction W_(t+1) from 3 consecutive 60s windows.",
                window_status: { consecutive_valid_windows: 3, windows_needed: 0 },
                latest_forecast: {
                    attack_forecast: true,
                    predicted_label: 1,
                    model_decision_score: 0.24,
                    attack_probability: 0.24,
                    applied_threshold: 0.12,
                    target_window_start: "2026-12-03 10:05:00",
                    target_window_end: "2026-12-03 10:06:00"
                }
            }
        });

        assert.equal(mockElements["live-fc-state-badge"].textContent, "ACTIVE");
        assert.equal(mockElements["live-fc-state-badge"].className, "status-badge healthy");
        assert.equal(mockElements["live-fc-step-3"].className, "live-warmup-step active");
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "ELEVATED RISK FORECAST (Investigate)");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "0.2400 (24.0%)");
        assert.equal(mockElements["live-fc-threshold"].innerHTML, "&theta; = 0.12");
        assert.equal(mockElements["live-fc-target-window"].textContent, "2026-12-03 10:05:00 -> 2026-12-03 10:06:00 UTC");

        // Benign active forecast displays clear low-risk outlook label
        dashboard.applyLiveStatus({
            session_state: "running",
            forecasting: {
                state: "active",
                applied_threshold: 0.12,
                window_status: { consecutive_valid_windows: 3, windows_needed: 0 },
                latest_forecast: {
                    attack_forecast: false,
                    predicted_label: 0,
                    model_decision_score: 0.06,
                    attack_probability: 0.06,
                    applied_threshold: 0.12,
                    target_window_start: "2026-12-03 10:06:00",
                    target_window_end: "2026-12-03 10:07:00"
                }
            }
        });
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "NORMAL TRAFFIC FORECAST (Low Risk)");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "0.0600 (6.0%)");

        // Unavailable state never displays fabricated risk scores
        dashboard.applyLiveStatus({
            session_state: "idle",
            forecasting: {
                state: "unavailable",
                applied_threshold: 0.12,
                latest_forecast: { attack_forecast: true, attack_probability: 0.99 }
            }
        });
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "Forecasting Engine Unavailable");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "--");
        assert.equal(mockElements["live-fc-target-window"].textContent, "--");
    });

    test("3. Gap-reset and error states clear stale forecasts, show warnings, and stop polling", () => {
        dashboard.applyLiveStatus({ session_state: "running", forecasting: { state: "warming_up", window_status: { consecutive_valid_windows: 1 } } });
        assert.equal(dashboard.isLivePollingActive(), true);

        dashboard.applyLiveStatus({
            session_state: "error",
            last_error: "Simulated Wi-Fi disconnect",
            counters: { packets_captured: 20, packets_processed: 15, packets_dropped_queue: 5, queue_overflowed: true },
            detection: { model_ready: true, latest_results: [] },
            forecasting: {
                state: "gap_reset",
                reason: "Forecast continuity reset (capture_error).",
                window_status: { consecutive_valid_windows: 0 },
                latest_forecast: { attack_forecast: true, attack_probability: 0.99 } // Even if present, MUST NOT render during gap_reset
            }
        });

        assert.equal(mockElements["live-state-text"].textContent, "ERROR");
        assert.equal(mockElements["live-start-btn"].disabled, false);
        assert.equal(mockElements["live-stop-btn"].disabled, true);
        assert.equal(mockElements["live-fc-state-badge"].textContent, "GAP_RESET");
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "Continuity Reset — No Forecast");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "--");
        assert.ok(mockElements["live-error-banner"].textContent.includes("Simulated Wi-Fi disconnect"));
        assert.ok(mockElements["live-error-banner"].textContent.includes("Queue overflow detected"));
        assert.equal(dashboard.isLivePollingActive(), false);
    });

    test("4. Start and Stop handlers guard against duplicate concurrent clicks and handle API errors", async () => {
        let startCalls = 0;
        let resolveStart;
        global.fetch = (url) => {
            if (url === "/api/live/start") {
                startCalls += 1;
                return new Promise((resolve) => { resolveStart = resolve; });
            }
            return Promise.resolve({ ok: true, json: async () => ({ records: [] }) });
        };

        // Fire two rapid clicks on Start Monitoring while request is in flight
        const p1 = dashboard.handleStartLiveMonitoring();
        const p2 = dashboard.handleStartLiveMonitoring();
        assert.equal(startCalls, 1);

        resolveStart({
            ok: false,
            status: 404,
            json: async () => ({ status: "error", message: "No Wi-Fi adapter exposed" })
        });
        await Promise.all([p1, p2]);

        assert.ok(mockElements["live-error-banner"].textContent.includes("No Wi-Fi adapter exposed"));
        assert.equal(dashboard.isLivePollingActive(), false);

        // Now test successful start + stop transition
        global.fetch = (url) => {
            if (url === "/api/live/start") {
                return Promise.resolve({
                    ok: true,
                    status: 200,
                    json: async () => ({ session_state: "running", forecasting: { state: "warming_up", window_status: { consecutive_valid_windows: 0 } } })
                });
            }
            if (url === "/api/live/stop") {
                return Promise.resolve({
                    ok: true,
                    status: 200,
                    json: async () => ({ session_state: "stopped", was_running: true, forecasting: { state: "warming_up", window_status: { consecutive_valid_windows: 0 } } })
                });
            }
            return Promise.resolve({ ok: true, json: async () => ({ records: [] }) });
        };

        await dashboard.handleStartLiveMonitoring();
        assert.equal(mockElements["live-state-text"].textContent, "RUNNING");
        assert.equal(dashboard.isLivePollingActive(), true);

        await dashboard.handleStopLiveMonitoring();
        assert.equal(mockElements["live-state-text"].textContent, "STOPPED");
        assert.equal(dashboard.isLivePollingActive(), false);
    });

    test("5. Network failures and overlapping polls handled cleanly", async () => {
        let statusCalls = 0;
        let resolvePoll;
        global.fetch = () => {
            statusCalls += 1;
            return new Promise((resolve) => { resolvePoll = resolve; });
        };

        const poll1 = dashboard.fetchLiveStatus();
        const poll2 = dashboard.fetchLiveStatus(); // Must skip while poll1 in-flight
        assert.equal(statusCalls, 1);

        resolvePoll({
            ok: true,
            status: 200,
            json: async () => ({ session_state: "idle", forecasting: { state: "unavailable" } })
        });
        await Promise.all([poll1, poll2]);

        // Simulate dropped connection
        global.fetch = () => Promise.reject(new Error("ECONNREFUSED"));
        await dashboard.fetchLiveStatus();
        assert.ok(mockElements["live-error-banner"].textContent.includes("Connection lost"));
    });

    test("6. Alerts and XSS payloads sanitized safely before DOM injection", () => {
        dashboard.renderLiveAlerts(
            [{ title: '<img src=x onerror="alert(1)">', severity: "CRITICAL", source_subsystem: "DETECTION", timestamp: "2026-12-03T10:00:00" }],
            ['<script>steal()</script>']
        );
        const html = mockElements["live-alerts-feed"].innerHTML;
        assert.equal(html.includes("<img"), false);
        assert.equal(html.includes("<script>"), false);
        assert.ok(html.includes("&lt;img"));
        assert.ok(html.includes("&lt;script&gt;"));
    });

    test("7. Stopped session retains forecast cleanly with neutral RETAINED (STOPPED) status", () => {
        dashboard.applyLiveStatus({
            session_state: "stopped",
            counters: { packets_captured: 37467, packets_processed: 37467, flows_completed: 123, flows_scored: 123, benign_flows: 123, attacks_detected: 0, attack_rate: 0.0 },
            forecasting: {
                state: "active",
                applied_threshold: 0.12,
                window_status: { consecutive_valid_windows: 3, windows_needed: 0 },
                latest_forecast: {
                    attack_forecast: true,
                    predicted_label: 1,
                    model_decision_score: 0.3073,
                    attack_probability: 0.3073,
                    applied_threshold: 0.12,
                    target_window_start: "2026-12-03 10:10:00",
                    target_window_end: "2026-12-03 10:11:00"
                }
            }
        });

        assert.equal(mockElements["live-state-text"].textContent, "STOPPED");
        assert.equal(mockElements["live-fc-state-badge"].textContent, "RETAINED (STOPPED)");
        assert.equal(mockElements["live-fc-state-badge"].className, "status-badge");
        assert.equal(mockElements["live-fc-step-1"].className, "live-warmup-step retained");
        assert.equal(mockElements["live-fc-step-2"].className, "live-warmup-step retained");
        assert.equal(mockElements["live-fc-step-3"].className, "live-warmup-step retained");
        assert.equal(mockElements["live-fc-warmup-count"].textContent, "3 / 3 windows (Last Session)");
        assert.ok(mockElements["live-fc-reason"].textContent.includes("last completed session"));
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "ELEVATED RISK FORECAST (Last Completed Session)");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "0.3073 (30.7%) (Last Session)");
        assert.equal(mockElements["live-fc-target-window"].textContent, "2026-12-03 10:10:00 -> 2026-12-03 10:11:00 UTC (Last Session)");
        assert.equal(dashboard.isLivePollingActive(), false);
    });

    test("8. Error session retains last forecast with neutral RETAINED (ERROR) status and stops animation", () => {
        dashboard.applyLiveStatus({
            session_state: "error",
            last_error: "Adapter unplugged after window evaluation",
            forecasting: {
                state: "active",
                applied_threshold: 0.12,
                window_status: { consecutive_valid_windows: 3, windows_needed: 0 },
                latest_forecast: {
                    attack_forecast: false,
                    predicted_label: 0,
                    model_decision_score: 0.075,
                    attack_probability: 0.075,
                    applied_threshold: 0.12,
                    target_window_start: "2026-12-03 10:12:00",
                    target_window_end: "2026-12-03 10:13:00"
                }
            }
        });

        assert.equal(mockElements["live-fc-state-badge"].textContent, "RETAINED (ERROR)");
        assert.equal(mockElements["live-fc-state-badge"].className, "status-badge");
        assert.equal(mockElements["live-fc-step-3"].className, "live-warmup-step retained");
        assert.ok(mockElements["live-fc-reason"].textContent.includes("error"));
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "NORMAL TRAFFIC FORECAST (Last Completed Session)");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "0.0750 (7.5%) (Last Session)");
        assert.equal(mockElements["live-fc-target-window"].textContent, "2026-12-03 10:12:00 -> 2026-12-03 10:13:00 UTC (Last Session)");
        assert.equal(dashboard.isLivePollingActive(), false);
    });

    test("9. Missing forecast payload or missing fields render safely without fabrication", () => {
        dashboard.applyLiveStatus({
            session_state: "stopped",
            forecasting: {
                state: "active",
                applied_threshold: 0.12,
                window_status: { consecutive_valid_windows: 3 },
                latest_forecast: null
            }
        });
        assert.equal(mockElements["live-fc-predicted-status"].textContent, "No forecast data available");
        assert.equal(mockElements["live-fc-risk-score"].textContent, "--");
        assert.equal(mockElements["live-fc-target-window"].textContent, "--");

        dashboard.applyLiveStatus({
            session_state: "running",
            forecasting: {
                state: "active",
                applied_threshold: 0.12,
                window_status: { consecutive_valid_windows: 3 },
                latest_forecast: { attack_forecast: false }
            }
        });
        assert.equal(mockElements["live-fc-risk-score"].textContent, "--");
        assert.equal(mockElements["live-fc-target-window"].textContent, "--");
    });

});
