/**
 * ==============================================================================
 * AI-Based Network Attack Forecasting - Dashboard Engine
 * Handles real-time model health queries, metrics integration, and honest UX states.
 * Aligned with flat /api/health and /api/metrics backend response schemas.
 * ==============================================================================
 */

// Global Chart.js instances for lifecycle management
let attackTypeChartInstance = null;
let trafficTrendChartInstance = null;

// Live Wi-Fi monitoring polling & concurrency state
const LIVE_POLL_INTERVAL_MS = 1500;
let livePollTimer = null;
let livePollInFlight = false;
let liveActionInFlight = false;
let lastKnownLiveState = "idle";
let lastAlertsPollMs = 0;

if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
        initDashboard();
    });
}

function initDashboard() {
    // Initial fetch of system health, metrics, live monitor state, and recent alerts
    fetchHealthStatus();
    fetchMetricsTelemetry();
    fetchLiveStatus();
    fetchLiveAlerts();

    // Setup manual refresh button
    const refreshBtn = document.getElementById("refresh-dashboard-btn");
    if (refreshBtn) {
        refreshBtn.addEventListener("click", () => {
            refreshBtn.classList.add("loading");
            Promise.all([
                fetchHealthStatus(),
                fetchMetricsTelemetry(),
                fetchLiveStatus(),
                fetchLiveAlerts()
            ]).finally(() => {
                refreshBtn.classList.remove("loading");
            });
        });
    }

    // Wire Live Wi-Fi Start/Stop controls
    const liveStartBtn = document.getElementById("live-start-btn");
    if (liveStartBtn) {
        liveStartBtn.addEventListener("click", () => {
            handleStartLiveMonitoring();
        });
    }

    const liveStopBtn = document.getElementById("live-stop-btn");
    if (liveStopBtn) {
        liveStopBtn.addEventListener("click", () => {
            handleStopLiveMonitoring();
        });
    }

    // Auto-poll health and metrics telemetry every 30 seconds
    setInterval(() => {
        fetchHealthStatus();
        fetchMetricsTelemetry();
    }, 30000);
}

/**
 * Applies flat /api/health response data to DOM elements.
 * Separated for testability and clean state updates.
 *
 * Expected backend schema:
 * {
 *   "status": "healthy" | "degraded",
 *   "application": "AI-Based Network Attack Forecasting System",
 *   "detection_model_loaded": boolean,
 *   "expected_feature_count": number,
 *   "supported_class_count": number,
 *   "forecasting_model_loaded": boolean,
 *   "forecasting_expected_feature_count": number,
 *   "forecasting_threshold": number | null
 * }
 */
function applyHealthData(data) {
    if (!data || typeof data !== "object") {
        applyHealthError();
        return;
    }

    const isHealthy = data.status === "healthy";
    const detLoaded = Boolean(data.detection_model_loaded);
    const fcLoaded = Boolean(data.forecasting_model_loaded);

    // 1. Top-bar Health Pill
    const healthPill = document.getElementById("health-pill");
    const healthPillText = document.getElementById("health-pill-text");
    if (healthPill && healthPillText) {
        healthPill.className = `health-pill ${isHealthy ? "healthy" : "degraded"}`;
        healthPillText.textContent = isHealthy ? "Engines Ready" : "Degraded Service";
    }

    // 2. Sidebar Status Indicator
    const systemDot = document.getElementById("system-dot");
    const systemLabel = document.getElementById("system-label");
    const systemDetail = document.getElementById("system-detail");
    if (systemDot && systemLabel && systemDetail) {
        systemDot.className = `status-dot ${isHealthy ? "healthy" : "degraded"}`;
        systemLabel.textContent = isHealthy ? "Operational" : "Degraded";

        if (isHealthy) {
            systemDetail.textContent = "Dual ML Engines Active";
        } else if (!detLoaded && !fcLoaded) {
            systemDetail.textContent = "All Engines Offline";
        } else if (!detLoaded) {
            systemDetail.textContent = "Detection Engine Offline";
        } else {
            systemDetail.textContent = "Forecasting Engine Offline";
        }
    }

    // 3. Detection Engine Card
    const detBadge = document.getElementById("detection-status-badge");
    const detClasses = document.getElementById("det-class-count");
    const detFeatures = document.getElementById("det-feature-count");

    if (detBadge) {
        detBadge.className = `status-badge ${detLoaded ? "healthy" : "degraded"}`;
        detBadge.textContent = detLoaded ? "Ready (Online)" : "Unavailable";
    }
    if (detClasses) {
        detClasses.textContent = detLoaded && typeof data.supported_class_count === "number" && data.supported_class_count > 0
            ? `${data.supported_class_count} Flow Classes`
            : "Unavailable";
    }
    if (detFeatures) {
        detFeatures.textContent = detLoaded && typeof data.expected_feature_count === "number" && data.expected_feature_count > 0
            ? `${data.expected_feature_count} Features`
            : "Unavailable";
    }

    // 4. Forecasting Engine Card
    const fcBadge = document.getElementById("forecasting-status-badge");
    const fcFeatures = document.getElementById("fc-feature-count");
    const fcThreshold = document.getElementById("fc-threshold");

    if (fcBadge) {
        fcBadge.className = `status-badge ${fcLoaded ? "healthy" : "degraded"}`;
        fcBadge.textContent = fcLoaded ? "Ready (Online)" : "Unavailable";
    }
    if (fcFeatures) {
        fcFeatures.textContent = fcLoaded && typeof data.forecasting_expected_feature_count === "number" && data.forecasting_expected_feature_count > 0
            ? `${data.forecasting_expected_feature_count} Features (Base + Lags)`
            : "Unavailable";
    }
    if (fcThreshold) {
        if (fcLoaded && data.forecasting_threshold !== undefined && data.forecasting_threshold !== null) {
            fcThreshold.innerHTML = `&theta; = ${data.forecasting_threshold}`;
        } else {
            fcThreshold.textContent = "Unavailable";
        }
    }

    // 5. Detection Page Status Indicator (if on /detection view)
    const detPageStatus = document.getElementById("det-page-status");
    if (detPageStatus) {
        detPageStatus.textContent = detLoaded
            ? `Engine Ready (${data.expected_feature_count || 70} Features)`
            : "Engine Offline";
    }
}

/**
 * Gracefully handles unresolvable /api/health failures.
 */
function applyHealthError() {
    const healthPill = document.getElementById("health-pill");
    const healthPillText = document.getElementById("health-pill-text");
    if (healthPill && healthPillText) {
        healthPill.className = "health-pill degraded";
        healthPillText.textContent = "Health Check Failed";
    }

    const systemDot = document.getElementById("system-dot");
    const systemLabel = document.getElementById("system-label");
    const systemDetail = document.getElementById("system-detail");
    if (systemDot && systemLabel && systemDetail) {
        systemDot.className = "status-dot degraded";
        systemLabel.textContent = "Unavailable";
        systemDetail.textContent = "API Health Check Unreachable";
    }

    const detBadge = document.getElementById("detection-status-badge");
    if (detBadge) {
        detBadge.className = "status-badge degraded";
        detBadge.textContent = "Unavailable";
    }

    const fcBadge = document.getElementById("forecasting-status-badge");
    if (fcBadge) {
        fcBadge.className = "status-badge degraded";
        fcBadge.textContent = "Unavailable";
    }

    const detPageStatus = document.getElementById("det-page-status");
    if (detPageStatus) {
        detPageStatus.textContent = "Engine Offline";
    }
}

/**
 * Queries GET /api/health to inspect model readiness dynamically.
 * Consumes flat response fields directly.
 */
async function fetchHealthStatus() {
    try {
        const response = await fetch("/api/health");
        // Status 200 (healthy) or 503 (degraded) both return valid health JSON
        const data = await response.json();
        applyHealthData(data);
    } catch (err) {
        console.warn("Failed to query /api/health:", err);
        applyHealthError();
    }
}

/**
 * Applies flat /api/metrics response data to DOM elements.
 * Separated for testability and clean state updates.
 *
 * Expected backend schema:
 * {
 *   "total_flows_inspected": number,
 *   "attacks_detected": number,
 *   "normal_flows": number,
 *   "attack_distribution": { [className: string]: number },
 *   "risk_level": string
 * }
 */
function applyMetricsData(data) {
    if (!data || typeof data !== "object") {
        applyMetricsError();
        return;
    }

    const total = typeof data.total_flows_inspected === "number" ? data.total_flows_inspected : 0;
    const attacks = typeof data.attacks_detected === "number" ? data.attacks_detected : 0;
    const breakdown = (data.attack_distribution && typeof data.attack_distribution === "object") ? data.attack_distribution : {};
    const riskLevel = typeof data.risk_level === "string" ? data.risk_level : (attacks > 0 ? "ELEVATED" : "NOMINAL");

    // Optional forecast windows count if provided by backend; otherwise honest N/A
    let windowsVal = null;
    const rawWindows = data.forecasted_attack_windows !== undefined
        ? data.forecasted_attack_windows
        : data.forecasted_windows_count;

    if (
        typeof rawWindows === "number" &&
        Number.isFinite(rawWindows) &&
        !Number.isNaN(rawWindows) &&
        rawWindows >= 0
    ) {
        windowsVal = rawWindows;
    }

    // Update KPI Elements
    const kpiTotal = document.getElementById("kpi-total-flows");
    const kpiAttacks = document.getElementById("kpi-attacks-detected");
    const kpiWindows = document.getElementById("kpi-forecasted-windows");
    const kpiRisk = document.getElementById("kpi-risk-level");
    const activityBadge = document.getElementById("activity-count-badge");

    if (kpiTotal) kpiTotal.textContent = total.toLocaleString();
    if (kpiAttacks) kpiAttacks.textContent = attacks.toLocaleString();
    if (kpiWindows) {
        kpiWindows.textContent = windowsVal !== null ? windowsVal.toLocaleString() : "N/A";
    }

    if (kpiRisk) {
        kpiRisk.textContent = riskLevel;
        if (riskLevel === "ELEVATED" || attacks > 0) {
            kpiRisk.className = "kpi-val";
            kpiRisk.style.color = "var(--accent-danger)";
        } else {
            kpiRisk.className = "kpi-val nominal";
            kpiRisk.style.color = "var(--accent-success)";
        }
    }

    if (activityBadge) {
        activityBadge.textContent = `${total.toLocaleString()} Events Logged`;
    }

    const temporalTrend = (data && Array.isArray(data.temporal_trend)) ? data.temporal_trend : [];
    const recentActivity = (data && Array.isArray(data.recent_activity)) ? data.recent_activity : [];

    // Chart handling: if no flows or empty breakdown, display honest empty states
    if (total === 0 || Object.keys(breakdown).length === 0) {
        renderEmptyCharts();
    } else {
        renderActiveCharts(breakdown, temporalTrend);
    }

    // Render persisted security activity feed
    renderRecentActivity(recentActivity, total);
}

/**
 * Handles unresolvable /api/metrics failures honestly.
 */
function applyMetricsError() {
    const kpiTotal = document.getElementById("kpi-total-flows");
    const kpiAttacks = document.getElementById("kpi-attacks-detected");
    const kpiWindows = document.getElementById("kpi-forecasted-windows");
    const kpiRisk = document.getElementById("kpi-risk-level");
    const activityBadge = document.getElementById("activity-count-badge");

    if (kpiTotal) kpiTotal.textContent = "0";
    if (kpiAttacks) kpiAttacks.textContent = "0";
    if (kpiWindows) kpiWindows.textContent = "Unavailable";
    if (kpiRisk) {
        kpiRisk.textContent = "NOMINAL";
        kpiRisk.className = "kpi-val nominal";
        kpiRisk.style.color = "var(--accent-success)";
    }
    if (activityBadge) {
        activityBadge.textContent = "0 Events Logged";
    }

    renderEmptyCharts();
    renderRecentActivity([], 0);
}

/**
 * Queries GET /api/metrics to populate KPI counters and charts.
 * Consumes flat response fields directly.
 */
async function fetchMetricsTelemetry() {
    try {
        const response = await fetch("/api/metrics");
        if (!response.ok) {
            applyMetricsError();
            return;
        }
        const data = await response.json();
        applyMetricsData(data);
    } catch (err) {
        console.warn("Telemetry metrics unavailable, maintaining honest baseline empty state:", err);
        applyMetricsError();
    }
}

/**
 * Renders honest empty-state overlays over charts when no data exists.
 */
function renderEmptyCharts() {
    const attackOverlay = document.getElementById("attack-chart-empty");
    const trendOverlay = document.getElementById("trend-chart-empty");

    if (attackOverlay) attackOverlay.classList.remove("hidden");
    if (trendOverlay) trendOverlay.classList.remove("hidden");

    // Clean up any stale chart instances
    if (attackTypeChartInstance) {
        try {
            attackTypeChartInstance.destroy();
        } catch (_) {}
        attackTypeChartInstance = null;
    }
    if (trafficTrendChartInstance) {
        try {
            trafficTrendChartInstance.destroy();
        } catch (_) {}
        trafficTrendChartInstance = null;
    }
}

/**
 * Escapes unsafe HTML characters to prevent XSS.
 * @param {any} str - Input value to sanitize
 * @returns {string} Sanitized string
 */
function escapeHTML(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

/**
 * Renders persisted security activity feed into #activity-container.
 * @param {Array} events - List of recent alert/event dictionaries
 * @param {number} totalFlows - Total flows inspected
 */
function renderRecentActivity(events, totalFlows = 0) {
    const container = document.getElementById("activity-container");
    if (!container) return;

    if (!Array.isArray(events) || events.length === 0) {
        container.innerHTML = `
            <div class="empty-activity-box">
                <div class="empty-icon">🛡️</div>
                <h4>No Network Activity Logged Yet</h4>
                <p>The system is initialized and standing by. Ingest network flow data using the detection engine or upload a continuous 60-second flow CSV to observe live telemetry.</p>
                <div class="action-buttons-group">
                    <a href="/detection" class="btn secondary-btn">Inspect Traffic Flow</a>
                    <a href="/predict" class="btn primary-btn">Forecast Attack Potential</a>
                </div>
            </div>
        `;
        return;
    }

    const rows = events.map(ev => {
        const sev = String(ev.severity || "").toUpperCase();
        const isCrit = sev === "CRITICAL";
        const badgeClass = isCrit ? "badge-attack" : (sev === "WARNING" ? "badge-warning" : "badge-info");
        const ts = escapeHTML(String(ev.timestamp || "--").replace("T", " ").split(".")[0]);
        const title = escapeHTML(ev.title || "Security Event");
        const sub = escapeHTML(ev.subsystem || "SYSTEM");
        const attack = escapeHTML(ev.attack_type || "NONE");

        return `
            <div class="activity-row" style="display: flex; justify-content: space-between; align-items: center; padding: 0.75rem 1rem; border-bottom: 1px solid var(--border-color); gap: 1rem;">
                <div style="display: flex; align-items: center; gap: 0.75rem; min-width: 0;">
                    <span style="font-size: 1.1rem;">${isCrit ? "🚨" : "⚠️"}</span>
                    <div style="min-width: 0;">
                        <div style="font-weight: 600; color: var(--text-primary); font-size: 0.9rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">${title}</div>
                        <div style="font-size: 0.75rem; color: var(--text-secondary);">${sub} &bull; Attack: <span style="color: ${isCrit ? "var(--accent-danger)" : "var(--accent-warning)"}; font-weight: 600;">${attack}</span></div>
                    </div>
                </div>
                <div style="display: flex; align-items: center; gap: 0.75rem; flex-shrink: 0;">
                    <span class="badge ${badgeClass}">${escapeHTML(ev.severity || "INFO")}</span>
                    <span style="font-size: 0.75rem; color: var(--text-muted);">${ts}</span>
                </div>
            </div>
        `;
    }).join("");

    container.innerHTML = `<div class="activity-list" style="display: flex; flex-direction: column;">${rows}</div>`;
}

/**
 * Renders Chart.js visualizations when telemetry records exist.
 * @param {object} breakdown - Attack category counts
 * @param {Array} temporalTrend - Chronological forecasting data points
 */
function renderActiveCharts(breakdown, temporalTrend = []) {
    const attackOverlay = document.getElementById("attack-chart-empty");
    const trendOverlay = document.getElementById("trend-chart-empty");

    if (attackOverlay) attackOverlay.classList.add("hidden");
    if (trendOverlay) trendOverlay.classList.add("hidden");

    // 1. Detected Attack Distribution Doughnut Chart
    const attackCtx = document.getElementById("attackTypeChart");
    if (attackCtx && typeof Chart !== "undefined") {
        const labels = Object.keys(breakdown);
        const counts = Object.values(breakdown);

        if (attackTypeChartInstance) {
            try {
                attackTypeChartInstance.destroy();
            } catch (_) {}
        }

        attackTypeChartInstance = new Chart(attackCtx, {
            type: "doughnut",
            data: {
                labels: labels.length ? labels : ["BENIGN"],
                datasets: [{
                    data: counts.length ? counts : [1],
                    backgroundColor: [
                        "#10b981", "#ef4444", "#f59e0b", "#06b6d4",
                        "#8b5cf6", "#ec4899", "#3b82f6", "#14b8a6"
                    ],
                    borderWidth: 1,
                    borderColor: "#1e293b"
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: { color: "#94a3b8", boxWidth: 12, padding: 10 }
                    }
                }
            }
        });
    }

    // 2. Temporal Threat Probability Trend Line Chart
    const trendCtx = document.getElementById("trafficTrendChart");
    if (trendCtx && typeof Chart !== "undefined" && Array.isArray(temporalTrend) && temporalTrend.length > 0) {
        if (trafficTrendChartInstance) {
            try {
                trafficTrendChartInstance.destroy();
            } catch (_) {}
        }

        const trendLabels = temporalTrend.map(p => {
            const raw = String(p.timestamp || "");
            const clean = raw.replace("T", " ").split(".")[0];
            return clean ? clean.split(" ")[1] || clean : (p.session_id || "Window");
        });
        const scores = temporalTrend.map(p => typeof p.decision_score === "number" ? p.decision_score : 0.0);
        const thresholdVal = typeof temporalTrend[0].threshold === "number" ? temporalTrend[0].threshold : 0.12;

        trafficTrendChartInstance = new Chart(trendCtx, {
            type: "line",
            data: {
                labels: trendLabels,
                datasets: [
                    {
                        label: "Decision Score",
                        data: scores,
                        borderColor: "#06b6d4",
                        backgroundColor: "rgba(6, 182, 212, 0.15)",
                        fill: true,
                        tension: 0.3,
                        pointRadius: 4,
                        pointBackgroundColor: scores.map(s => s >= thresholdVal ? "#ef4444" : "#10b981")
                    },
                    {
                        label: `Threshold (\u03B8 = ${thresholdVal})`,
                        data: Array(scores.length).fill(thresholdVal),
                        borderColor: "#ef4444",
                        borderDash: [5, 5],
                        fill: false,
                        pointRadius: 0
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        min: 0,
                        max: 1.0,
                        grid: { color: "rgba(255, 255, 255, 0.05)" },
                        ticks: { color: "#94a3b8" }
                    },
                    x: {
                        grid: { color: "rgba(255, 255, 255, 0.05)" },
                        ticks: { color: "#94a3b8" }
                    }
                },
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: { color: "#94a3b8", boxWidth: 12, padding: 10 }
                    }
                }
            }
        });
    }
}

// ==============================================================================
// Live Wi-Fi Monitoring Controller & Telemetry Rendering (Task 5C)
// ==============================================================================

function isLivePollingActive() {
    return livePollTimer !== null;
}

function startLivePolling() {
    if (livePollTimer !== null) {
        return;
    }
    livePollTimer = setInterval(() => {
        fetchLiveStatus();
    }, LIVE_POLL_INTERVAL_MS);
}

function stopLivePolling() {
    if (livePollTimer !== null) {
        clearInterval(livePollTimer);
        livePollTimer = null;
    }
}

function syncLiveButtons(sessionState, isBusy) {
    const startBtn = document.getElementById("live-start-btn");
    const stopBtn = document.getElementById("live-stop-btn");
    const normalized = String(sessionState || "idle").toLowerCase();
    const isRunning = normalized === "running";
    const isStopping = normalized === "stopping";

    if (startBtn) {
        startBtn.disabled = Boolean(isBusy || isRunning || isStopping);
    }
    if (stopBtn) {
        stopBtn.disabled = Boolean(isBusy || !isRunning);
    }
}

function showLiveBanner(message, isError = false) {
    const banner = document.getElementById("live-error-banner");
    if (!banner) return;

    if (!message) {
        banner.className = "live-alert-banner hidden";
        banner.textContent = "";
        return;
    }

    banner.className = isError ? "live-alert-banner error" : "live-alert-banner";
    banner.textContent = String(message);
}

function applyLiveError(message) {
    showLiveBanner(message || "Unable to communicate with live monitoring backend.", true);
    syncLiveButtons(lastKnownLiveState, liveActionInFlight);
}

function formatSafeNumber(val, defaultVal = 0) {
    const num = Number(val);
    return Number.isFinite(num) && num >= 0 ? num.toLocaleString() : String(defaultVal);
}

function applyLiveStatus(data) {
    if (!data || typeof data !== "object") {
        applyLiveError("Received malformed response from /api/live/status.");
        return;
    }

    const sessionState = String(data.session_state || "idle").toLowerCase();
    const prevState = lastKnownLiveState;
    lastKnownLiveState = sessionState;

    // 1. State badge & buttons
    const stateBadge = document.getElementById("live-state-badge");
    const stateText = document.getElementById("live-state-text");
    const allowedStates = new Set(["idle", "running", "stopping", "stopped", "error"]);
    const badgeClassState = allowedStates.has(sessionState) ? sessionState : "idle";

    if (stateBadge) {
        stateBadge.className = `live-state-badge ${badgeClassState}`;
    }
    if (stateText) {
        stateText.textContent = sessionState.toUpperCase();
    }
    syncLiveButtons(sessionState, liveActionInFlight);

    // 2. Selected Wi-Fi Adapter Information
    const adapterInfoEl = document.getElementById("live-adapter-info");
    if (adapterInfoEl) {
        const iface = data.interface && typeof data.interface === "object" ? data.interface : {};
        const primaryName = iface.friendly_name || iface.description || iface.device_name;
        if (primaryName) {
            const descPart = iface.description && iface.description !== primaryName ? ` — ${iface.description}` : "";
            const linkPart = iface.link_type_name ? ` [${iface.link_type_name}]` : "";
            adapterInfoEl.textContent = `Adapter: ${primaryName}${descPart}${linkPart}`;
        } else {
            adapterInfoEl.textContent = "Adapter: Auto-select active Wi-Fi interface on start";
        }
    }

    // 3. Live Network Telemetry Counters
    const counters = data.counters && typeof data.counters === "object" ? data.counters : {};
    const pktCapEl = document.getElementById("live-packets-captured");
    const pktProcEl = document.getElementById("live-packets-processed");
    const pktDropEl = document.getElementById("live-packets-dropped");
    const flowsCompEl = document.getElementById("live-flows-completed");
    const flowsScoredEl = document.getElementById("live-flows-scored");
    const attacksDetEl = document.getElementById("live-attacks-detected");
    const benignEl = document.getElementById("live-benign-flows");
    const attackRateEl = document.getElementById("live-attack-rate");

    if (pktCapEl) pktCapEl.textContent = formatSafeNumber(counters.packets_captured, 0);
    if (pktProcEl) pktProcEl.textContent = formatSafeNumber(counters.packets_processed, 0);
    if (pktDropEl) pktDropEl.textContent = formatSafeNumber(counters.packets_dropped_queue, 0);
    if (flowsCompEl) flowsCompEl.textContent = formatSafeNumber(counters.flows_completed, 0);
    if (flowsScoredEl) flowsScoredEl.textContent = formatSafeNumber(counters.flows_scored, 0);
    if (attacksDetEl) attacksDetEl.textContent = formatSafeNumber(counters.attacks_detected, 0);
    if (benignEl) benignEl.textContent = formatSafeNumber(counters.benign_flows, 0);
    if (attackRateEl) {
        const rateNum = Number(counters.attack_rate);
        attackRateEl.textContent = Number.isFinite(rateNum) && rateNum >= 0 ? `${rateNum.toFixed(2)}%` : "0.00%";
    }

    // 4. Observed Flow Detection Results
    const det = data.detection && typeof data.detection === "object" ? data.detection : {};
    const detBadge = document.getElementById("live-det-status-badge");
    const detLatestLabel = document.getElementById("live-det-latest-label");
    const detLatestConf = document.getElementById("live-det-latest-confidence");
    const detDistEl = document.getElementById("live-det-distribution");
    const detRecentEl = document.getElementById("live-det-recent-list");

    if (detBadge) {
        if (det.model_ready === false) {
            detBadge.className = "status-badge degraded";
            detBadge.textContent = "Unavailable";
        } else if (sessionState === "running") {
            detBadge.className = "status-badge healthy";
            detBadge.textContent = "Inspecting";
        } else if (sessionState === "error") {
            detBadge.className = "status-badge degraded";
            detBadge.textContent = "Error";
        } else {
            detBadge.className = "status-badge";
            detBadge.textContent = "Standing By";
        }
    }

    const latestResults = Array.isArray(det.latest_results) ? det.latest_results : [];
    const latestFlow = latestResults.length > 0 ? latestResults[latestResults.length - 1] : null;
    if (detLatestLabel && detLatestConf) {
        if (latestFlow && typeof latestFlow === "object") {
            const labelStr = String(latestFlow.predicted_label || "UNKNOWN");
            const isAtk = Boolean(latestFlow.is_attack);
            const confVal = Number(latestFlow.confidence);
            const confText = Number.isFinite(confVal) ? `${(confVal * 100).toFixed(1)}%` : "--";
            detLatestLabel.textContent = labelStr;
            detLatestLabel.style.color = isAtk ? "var(--accent-danger)" : "var(--accent-success)";
            detLatestConf.textContent = `${confText} (${isAtk ? "ATTACK" : "BENIGN"})`;
        } else {
            detLatestLabel.textContent = "No flows scored yet";
            detLatestLabel.style.color = "";
            detLatestConf.textContent = "--";
        }
    }

    if (detDistEl) {
        const dist = det.class_distribution && typeof det.class_distribution === "object" ? det.class_distribution : {};
        const entries = Object.entries(dist);
        if (entries.length === 0) {
            detDistEl.innerHTML = `<span class="live-muted-note">No finalized flows evaluated yet.</span>`;
        } else {
            entries.sort((a, b) => Number(b[1]) - Number(a[1]));
            detDistEl.innerHTML = entries.map(([cls, count]) => {
                const isAtk = cls !== "BENIGN";
                return `<span class="live-dist-chip ${isAtk ? "attack" : ""}">${escapeHTML(cls)}: ${formatSafeNumber(count, 0)}</span>`;
            }).join("");
        }
    }

    if (detRecentEl) {
        if (latestResults.length === 0) {
            detRecentEl.innerHTML = `<div class="live-muted-note">Start live monitoring to inspect finalized network flows.</div>`;
        } else {
            const recentSlice = latestResults.slice(-5).reverse();
            detRecentEl.innerHTML = recentSlice.map(item => {
                const lbl = escapeHTML(item.predicted_label || "UNKNOWN");
                const isAtk = Boolean(item.is_attack);
                const confNum = Number(item.confidence);
                const confStr = Number.isFinite(confNum) ? `${(confNum * 100).toFixed(1)}%` : "--";
                const portStr = item.dst_port !== undefined ? `Port ${escapeHTML(item.dst_port)}` : "";
                const reasonStr = item.termination_reason ? escapeHTML(item.termination_reason) : "";
                return `
                    <div class="live-recent-row">
                        <div>
                            <strong style="color: ${isAtk ? "var(--accent-danger)" : "var(--accent-success)"};">${lbl}</strong>
                            <span class="live-muted-note"> &bull; ${portStr}${reasonStr ? ` (${reasonStr})` : ""}</span>
                        </div>
                        <span class="badge ${isAtk ? "badge-attack" : "badge-info"}">${confStr}</span>
                    </div>
                `;
            }).join("");
        }
    }

    // 5. Prospective 1-Minute Lookahead Forecasting Panel (Zero Fabrication)
    const fc = data.forecasting && typeof data.forecasting === "object" ? data.forecasting : {};
    const fcStateRaw = String(fc.state || "unavailable").toLowerCase();
    const fcStateUpper = fcStateRaw.toUpperCase();
    const fcBadge = document.getElementById("live-fc-state-badge");
    const fcWarmupCount = document.getElementById("live-fc-warmup-count");
    const fcReasonEl = document.getElementById("live-fc-reason");
    const fcPredStatusEl = document.getElementById("live-fc-predicted-status");
    const fcRiskEl = document.getElementById("live-fc-risk-score");
    const fcThreshEl = document.getElementById("live-fc-threshold");
    const fcTargetEl = document.getElementById("live-fc-target-window");

    const latestFc = fc.latest_forecast && typeof fc.latest_forecast === "object" ? fc.latest_forecast : null;
    const isSessionLive = sessionState === "running" || sessionState === "stopping";
    const isRetainedForecast = fcStateRaw === "active" && Boolean(latestFc) && !isSessionLive;

    if (fcBadge) {
        if (isRetainedForecast) {
            fcBadge.textContent = sessionState === "error" ? "RETAINED (ERROR)" : "RETAINED (STOPPED)";
            fcBadge.className = "status-badge";
        } else {
            fcBadge.textContent = fcStateUpper;
            if (fcStateRaw === "active") {
                fcBadge.className = "status-badge healthy";
            } else if (fcStateRaw === "unavailable") {
                fcBadge.className = "status-badge degraded";
            } else {
                fcBadge.className = "status-badge warning";
            }
        }
    }

    const winStatus = fc.window_status && typeof fc.window_status === "object" ? fc.window_status : {};
    const consecRaw = Number(winStatus.consecutive_valid_windows);
    const consec = fcStateRaw === "unavailable"
        ? 0
        : (Number.isFinite(consecRaw) ? Math.max(0, Math.min(3, Math.trunc(consecRaw))) : 0);

    if (fcWarmupCount) {
        if (fcStateRaw === "gap_reset") {
            fcWarmupCount.textContent = `${consec} / 3 windows (Continuity Reset)`;
        } else if (fcStateRaw === "unavailable") {
            fcWarmupCount.textContent = "Unavailable";
        } else if (isRetainedForecast) {
            fcWarmupCount.textContent = `${consec} / 3 windows (Last Session)`;
        } else {
            fcWarmupCount.textContent = `${consec} / 3 windows (60s each)`;
        }
    }

    for (let i = 1; i <= 3; i++) {
        const stepEl = document.getElementById(`live-fc-step-${i}`);
        if (!stepEl) continue;
        if (isRetainedForecast) {
            stepEl.className = "live-warmup-step retained";
        } else if (fcStateRaw === "active" && isSessionLive) {
            stepEl.className = "live-warmup-step active";
        } else if (fcStateRaw === "gap_reset") {
            stepEl.className = i <= consec ? "live-warmup-step reset" : "live-warmup-step";
        } else if (i <= consec && fcStateRaw !== "unavailable") {
            stepEl.className = "live-warmup-step filled";
        } else {
            stepEl.className = "live-warmup-step";
        }
    }

    if (fcReasonEl) {
        if (isRetainedForecast) {
            fcReasonEl.textContent = sessionState === "error"
                ? "Session ended with an error — showing retained final forecast from the last completed window (not live)."
                : "Session stopped — showing retained final forecast from the last completed session (not live).";
        } else {
            fcReasonEl.textContent = String(fc.reason || "Waiting for consecutive 60-second windows.");
        }
    }

    const thVal = Number(fc.applied_threshold);
    if (fcThreshEl) {
        fcThreshEl.innerHTML = Number.isFinite(thVal) ? `&theta; = ${thVal.toFixed(2)}` : "&theta; = 0.12";
    }

    // Strict guard: only show forecast metrics when state is ACTIVE and payload exists
    if (fcStateRaw === "active" && latestFc) {
        const rawScore = latestFc.attack_probability ?? latestFc.model_decision_score;
        const score = rawScore !== null && rawScore !== undefined && rawScore !== "" ? Number(rawScore) : NaN;
        const isFcAttack = Boolean(latestFc.attack_forecast);
        if (fcPredStatusEl) {
            if (isRetainedForecast) {
                fcPredStatusEl.textContent = isFcAttack
                    ? "ELEVATED RISK FORECAST (Last Completed Session)"
                    : "NORMAL TRAFFIC FORECAST (Last Completed Session)";
            } else {
                fcPredStatusEl.textContent = isFcAttack
                    ? "ELEVATED RISK FORECAST (Investigate)"
                    : "NORMAL TRAFFIC FORECAST (Low Risk)";
            }
            fcPredStatusEl.style.color = isFcAttack ? "var(--accent-danger)" : "var(--accent-success)";
        }
        if (fcRiskEl) {
            const baseRiskText = Number.isFinite(score)
                ? `${score.toFixed(4)} (${(score * 100).toFixed(1)}%)`
                : "--";
            fcRiskEl.textContent = Number.isFinite(score) && isRetainedForecast
                ? `${baseRiskText} (Last Session)`
                : baseRiskText;
        }
        if (fcTargetEl) {
            const tgtS = latestFc.target_window_start ? String(latestFc.target_window_start).trim() : "";
            const tgtE = latestFc.target_window_end ? String(latestFc.target_window_end).trim() : "";
            if (tgtS && tgtE) {
                const suffix = isRetainedForecast ? " UTC (Last Session)" : " UTC";
                fcTargetEl.textContent = `${tgtS} -> ${tgtE}${suffix}`;
            } else {
                fcTargetEl.textContent = "--";
            }
        }
    } else {
        if (fcPredStatusEl) {
            if (fcStateRaw === "gap_reset") {
                fcPredStatusEl.textContent = "Continuity Reset — No Forecast";
                fcPredStatusEl.style.color = "var(--accent-warning)";
            } else if (fcStateRaw === "unavailable") {
                fcPredStatusEl.textContent = "Forecasting Engine Unavailable";
                fcPredStatusEl.style.color = "var(--accent-danger)";
            } else if (fcStateRaw === "active") {
                fcPredStatusEl.textContent = "No forecast data available";
                fcPredStatusEl.style.color = "var(--text-secondary)";
            } else {
                fcPredStatusEl.textContent = "Awaiting 3 consecutive windows";
                fcPredStatusEl.style.color = "var(--text-secondary)";
            }
        }
        if (fcRiskEl) fcRiskEl.textContent = "--";
        if (fcTargetEl) fcTargetEl.textContent = "--";
    }

    // 6. Alerts, Errors & Overflow / Drop Warnings
    const warnings = [];
    if (data.last_error) {
        warnings.push(`Capture Error: ${data.last_error}`);
    }
    if (counters.queue_overflowed || Number(counters.packets_dropped_queue) > 0) {
        warnings.push(`Queue overflow detected (${formatSafeNumber(counters.packets_dropped_queue, 0)} packet(s) dropped); forecasting continuity reset.`);
    }
    const capDiag = data.capture_diagnostics && typeof data.capture_diagnostics === "object" ? data.capture_diagnostics : {};
    if (Number(capDiag.kernel_packets_dropped) > 0) {
        warnings.push(`Npcap kernel ring buffer reported ${formatSafeNumber(capDiag.kernel_packets_dropped, 0)} dropped packet(s).`);
    }
    if (Array.isArray(capDiag.warnings)) {
        capDiag.warnings.forEach(w => { if (w) warnings.push(String(w)); });
    }
    const persist = data.persistence && typeof data.persistence === "object" ? data.persistence : {};
    if (Array.isArray(persist.warnings)) {
        persist.warnings.forEach(w => { if (w) warnings.push(String(w)); });
    }

    if (data.last_error || sessionState === "error") {
        showLiveBanner(warnings.join(" | "), true);
    } else if (warnings.length > 0) {
        showLiveBanner(warnings.join(" | "), false);
    } else {
        showLiveBanner("");
    }

    // 7. Manage adaptive polling lifecycle
    if (sessionState === "running" || sessionState === "stopping") {
        startLivePolling();
        const nowMs = Date.now();
        if (nowMs - lastAlertsPollMs >= 6000) {
            lastAlertsPollMs = nowMs;
            fetchLiveAlerts(warnings);
        }
    } else {
        stopLivePolling();
        if (prevState === "running" || prevState === "stopping") {
            fetchMetricsTelemetry();
            fetchLiveAlerts(warnings);
            if (typeof window !== "undefined" && typeof window.fetchGlobalUnreadAlertsCount === "function") {
                window.fetchGlobalUnreadAlertsCount();
            }
        }
    }
}

function renderLiveAlerts(alerts, runtimeWarnings = []) {
    const container = document.getElementById("live-alerts-feed");
    if (!container) return;

    const warningItems = Array.isArray(runtimeWarnings)
        ? runtimeWarnings.filter(Boolean).map(w => `
            <div class="live-recent-row">
                <div>
                    <strong style="color: var(--accent-warning);">RUNTIME</strong>
                    <span class="live-muted-note"> &bull; ${escapeHTML(w)}</span>
                </div>
                <span class="badge badge-warning">WARN</span>
            </div>
        `)
        : [];

    const alertItems = Array.isArray(alerts)
        ? alerts.slice(0, 4).map(ev => {
            const sev = String(ev.severity || "INFO").toUpperCase();
            const isCrit = sev === "CRITICAL";
            const badgeCls = isCrit ? "badge-attack" : (sev === "WARNING" ? "badge-warning" : "badge-info");
            const ts = escapeHTML(String(ev.timestamp || "--").replace("T", " ").split(".")[0]);
            const title = escapeHTML(ev.title || "Security Alert");
            const sub = escapeHTML(ev.source_subsystem || ev.subsystem || "SYSTEM");
            return `
                <div class="live-recent-row">
                    <div>
                        <strong style="color: ${isCrit ? "var(--accent-danger)" : "var(--text-primary)"};">${title}</strong>
                        <span class="live-muted-note"> &bull; ${sub} (${ts})</span>
                    </div>
                    <span class="badge ${badgeCls}">${escapeHTML(sev)}</span>
                </div>
            `;
        })
        : [];

    const combined = warningItems.concat(alertItems);
    if (combined.length === 0) {
        container.innerHTML = `<div class="live-muted-note">No active capture warnings or triggered alerts.</div>`;
    } else {
        container.innerHTML = combined.join("");
    }
}

async function fetchLiveStatus() {
    if (livePollInFlight || typeof fetch !== "function") {
        return;
    }
    livePollInFlight = true;
    try {
        const response = await fetch("/api/live/status");
        const data = await response.json();
        if (!response.ok) {
            applyLiveError(data && data.message ? data.message : `Live status request failed (${response.status}).`);
            return;
        }
        applyLiveStatus(data);
    } catch (err) {
        console.warn("Failed to query /api/live/status:", err);
        applyLiveError("Connection lost while polling live capture status.");
    } finally {
        livePollInFlight = false;
    }
}

async function fetchLiveAlerts(runtimeWarnings = []) {
    if (typeof fetch !== "function") {
        renderLiveAlerts([], runtimeWarnings);
        return;
    }
    try {
        const response = await fetch("/api/alerts?limit=4&page=1");
        if (!response.ok) {
            renderLiveAlerts([], runtimeWarnings);
            return;
        }
        const data = await response.json();
        const records = data && Array.isArray(data.records) ? data.records : [];
        renderLiveAlerts(records, runtimeWarnings);
    } catch (_) {
        renderLiveAlerts([], runtimeWarnings);
    }
}

async function handleStartLiveMonitoring() {
    if (liveActionInFlight || typeof fetch !== "function") {
        return;
    }
    liveActionInFlight = true;
    syncLiveButtons(lastKnownLiveState, true);
    showLiveBanner("");

    try {
        const response = await fetch("/api/live/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ promiscuous: false, persist_history: true })
        });
        const data = await response.json();
        if (!response.ok || (data && data.status === "error")) {
            applyLiveError(data && data.message ? data.message : `Failed to start monitoring (${response.status}).`);
            if (response.status === 409) {
                startLivePolling();
            }
            return;
        }
        applyLiveStatus(data);
        fetchLiveAlerts();
    } catch (err) {
        console.warn("Start monitoring failed:", err);
        applyLiveError("Network error while starting live Wi-Fi capture.");
    } finally {
        liveActionInFlight = false;
        syncLiveButtons(lastKnownLiveState, false);
    }
}

async function handleStopLiveMonitoring() {
    if (liveActionInFlight || typeof fetch !== "function") {
        return;
    }
    liveActionInFlight = true;
    syncLiveButtons("stopping", true);

    try {
        const response = await fetch("/api/live/stop", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ timeout_sec: 5.0 })
        });
        const data = await response.json();
        if (!response.ok || (data && data.status === "error")) {
            applyLiveError(data && data.message ? data.message : `Failed to stop monitoring (${response.status}).`);
            return;
        }
        applyLiveStatus(data);
        fetchMetricsTelemetry();
        fetchLiveAlerts();
        if (typeof window !== "undefined" && typeof window.fetchGlobalUnreadAlertsCount === "function") {
            window.fetchGlobalUnreadAlertsCount();
        }
    } catch (err) {
        console.warn("Stop monitoring failed:", err);
        applyLiveError("Network error while stopping live Wi-Fi capture.");
    } finally {
        liveActionInFlight = false;
        syncLiveButtons(lastKnownLiveState, false);
    }
}

// Export for Node.js unit testing environments
if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        applyHealthData,
        applyHealthError,
        applyMetricsData,
        applyMetricsError,
        renderEmptyCharts,
        renderActiveCharts,
        renderRecentActivity,
        escapeHTML,
        applyLiveStatus,
        applyLiveError,
        renderLiveAlerts,
        handleStartLiveMonitoring,
        handleStopLiveMonitoring,
        fetchLiveStatus,
        startLivePolling,
        stopLivePolling,
        isLivePollingActive
    };
}
