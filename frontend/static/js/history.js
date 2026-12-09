/**
 * History & Results Management Controller (Phase 7.4.4)
 * Handles dual-category audit logs (Flow Attack Detection and 1-Minute Temporal Forecasting),
 * asynchronous pagination, search, status filtering, session drill-downs, Chart.js visualizations,
 * and cascading session deletion with confirmation.
 */

// =============================================================================
// Pure Helper Functions (Exported for Unit Testing)
// =============================================================================

/**
 * Escapes unsafe HTML characters to prevent XSS.
 * @param {any} str - Input value to sanitize
 * @returns {string} Sanitized HTML string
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
 * Formats numeric values with comma separators.
 * @param {number|string} val - Number to format
 * @returns {string} Comma-separated string or "--"
 */
function formatNumber(val) {
    const num = Number(val);
    if (isNaN(num) || val === null || val === undefined) return "--";
    return num.toLocaleString();
}

/**
 * Formats a float score (0.0 to 1.0) into a percentage string (e.g. 15.00%).
 * @param {number|string} score - Score value
 * @returns {string} Percentage string
 */
function formatScorePercent(score) {
    const num = Number(score);
    if (isNaN(num) || score === null || score === undefined) return "--";
    return (num * 100).toFixed(2) + "%";
}

/**
 * Formats an attack rate percentage (0.0 to 100.0) into a formatted string (e.g. 3.50%).
 * @param {number|string} rate - Percentage rate
 * @returns {string} Rate string
 */
function formatRatePercent(rate) {
    const num = Number(rate);
    if (isNaN(num) || rate === null || rate === undefined) return "--";
    return num.toFixed(2) + "%";
}

/**
 * Formats UTC ISO timestamp string into a readable format.
 * @param {string} ts - Timestamp string
 * @returns {string} Clean formatted timestamp or "--"
 */
function formatTimestamp(ts) {
    if (!ts || typeof ts !== "string") return "--";
    const clean = ts.replace("T", " ").split(".")[0];
    return clean || "--";
}

/**
 * Calculates start index, end index, and total pages for pagination display.
 * @param {number} page - Current page (1-based)
 * @param {number} pageSize - Number of items per page
 * @param {number} totalRecords - Total count of matching items
 * @returns {object} { startIndex, endIndex, totalPages }
 */
function calculatePaginationSlice(page, pageSize, totalRecords) {
    const safePage = Math.max(1, parseInt(page, 10) || 1);
    const safeSize = Math.max(1, parseInt(pageSize, 10) || 20);
    const safeTotal = Math.max(0, parseInt(totalRecords, 10) || 0);

    const totalPages = safeTotal > 0 ? Math.ceil(safeTotal / safeSize) : 1;
    const startIndex = safeTotal > 0 ? (safePage - 1) * safeSize + 1 : 0;
    const endIndex = Math.min(safePage * safeSize, safeTotal);

    return {
        page: safePage,
        pageSize: safeSize,
        totalRecords: safeTotal,
        totalPages,
        startIndex,
        endIndex
    };
}

/**
 * Generates an HTML status badge based on threat counts and analysis outcome.
 * @param {string} analysisStatus - COMPLETED, PARTIAL, FAILED
 * @param {number} threatCount - Number of malicious flows or alert windows
 * @param {boolean} isForecasting - True if forecasting subsystem
 * @returns {string} Badge HTML
 */
function getStatusBadgeHTML(analysisStatus, threatCount, isForecasting = false) {
    const status = String(analysisStatus || "COMPLETED").toUpperCase();
    const count = parseInt(threatCount, 10) || 0;

    if (status === "FAILED") {
        return '<span class="badge badge-attack">FAILED</span>';
    }
    if (status === "PARTIAL") {
        return '<span class="badge badge-info">PARTIAL</span>';
    }

    if (count > 0) {
        const label = isForecasting ? `ALERT (${count})` : `THREATS (${count})`;
        return `<span class="badge badge-attack">${escapeHTML(label)}</span>`;
    }

    const cleanLabel = isForecasting ? "NORMAL" : "CLEAN";
    return `<span class="badge badge-benign">${escapeHTML(cleanLabel)}</span>`;
}

/**
 * Extracts and formats global KPI summary metrics from API response.
 * @param {object} apiData - Response from GET /api/history/summary
 * @returns {object} Formatted summary stats
 */
function parseHistorySummary(apiData) {
    if (!apiData || apiData.status !== "success" || !apiData.summary) {
        return {
            detSessions: 0,
            fcSessions: 0,
            totalFlows: 0,
            totalAttackWindows: 0,
            totalThreats: 0
        };
    }

    const s = apiData.summary;
    const det = s.detection || {};
    const fc = s.forecasting || {};
    const ov = s.overall || {};

    return {
        detSessions: Number(det.total_sessions || 0),
        fcSessions: Number(fc.total_sessions || 0),
        totalFlows: Number(ov.total_flows_inspected || (Number(det.total_flows || 0) + Number(fc.total_flows || 0))),
        totalAttackWindows: Number(fc.attack_windows || 0),
        totalThreats: Number(ov.total_threats_identified || (Number(det.total_attacks || 0) + Number(fc.attack_windows || 0)))
    };
}

/**
 * Prepares Chart.js Doughnut data structure for detection multi-class distribution.
 * @param {object} classDistribution - Dictionary mapping category name to count
 * @returns {object} Chart.js data configuration
 */
function prepareDetectionDoughnutData(classDistribution) {
    const dist = classDistribution && typeof classDistribution === "object" ? classDistribution : {};
    const labels = Object.keys(dist);
    const counts = labels.map(k => Number(dist[k]) || 0);

    const defaultColors = [
        "rgba(16, 185, 129, 0.8)",   // BENIGN (Emerald)
        "rgba(239, 68, 68, 0.85)",   // DDoS (Red)
        "rgba(245, 158, 11, 0.85)",   // PortScan (Amber)
        "rgba(6, 182, 212, 0.85)",   // Bot (Cyan)
        "rgba(139, 92, 246, 0.85)",  // Infiltration (Purple)
        "rgba(236, 72, 153, 0.85)",  // Web Attack (Pink)
        "rgba(249, 115, 22, 0.85)"   // Brute Force (Orange)
    ];

    const backgroundColors = labels.map((label, idx) => {
        if (label === "BENIGN") return "rgba(16, 185, 129, 0.8)";
        return defaultColors[(idx % (defaultColors.length - 1)) + 1];
    });

    return {
        labels,
        datasets: [{
            data: counts,
            backgroundColor: backgroundColors,
            borderColor: "rgba(15, 23, 42, 0.8)",
            borderWidth: 2
        }]
    };
}

/**
 * Prepares Chart.js Line chart data structure for chronological forecasting window timeline.
 * @param {Array} windowRecords - Ordered array of 60s window dictionaries
 * @param {number} appliedThreshold - Decision boundary threshold (0.12)
 * @returns {object} Chart.js data configuration
 */
function prepareForecastingTimelineData(windowRecords, appliedThreshold = 0.12) {
    const records = Array.isArray(windowRecords) ? windowRecords : [];
    const threshold = Number(appliedThreshold) || 0.12;

    const labels = records.map(r => {
        if (r.window_timestamp) {
            const parts = r.window_timestamp.replace("T", " ").split(" ");
            return parts[1] ? parts[1].split(".")[0] : parts[0];
        }
        return `W_${r.window_index}`;
    });

    const scores = records.map(r => {
        const val = typeof r.model_decision_score === "number" ? r.model_decision_score : Number(r.attack_probability);
        return isNaN(val) ? 0.0 : Number(val.toFixed(4));
    });

    const thresholdLine = records.map(() => threshold);

    const pointColors = scores.map(s => s >= threshold ? "rgba(239, 68, 68, 1)" : "rgba(6, 182, 212, 1)");

    return {
        labels,
        datasets: [
            {
                label: "Model Decision Score (Tree Votes)",
                data: scores,
                borderColor: "rgba(6, 182, 212, 0.9)",
                backgroundColor: "rgba(6, 182, 212, 0.15)",
                fill: true,
                tension: 0.2,
                pointRadius: 4,
                pointBackgroundColor: pointColors,
                pointBorderColor: "#fff",
                pointBorderWidth: 1
            },
            {
                label: `Decision Threshold (θ = ${threshold})`,
                data: thresholdLine,
                borderColor: "rgba(239, 68, 68, 0.9)",
                borderDash: [6, 4],
                borderWidth: 2,
                fill: false,
                pointRadius: 0
            }
        ]
    };
}


// =============================================================================
// History UI Controller (Browser Runtime)
// =============================================================================

class HistoryController {
    constructor() {
        this.activeCategory = "detection";

        this.detectionState = {
            page: 1,
            limit: 20,
            search: "",
            status: "ALL",
            totalRecords: 0,
            totalPages: 1,
            isLoading: false
        };

        this.forecastingState = {
            page: 1,
            limit: 20,
            search: "",
            status: "ALL",
            totalRecords: 0,
            totalPages: 1,
            isLoading: false
        };

        this.pendingDeletion = null;
        this.detectionChart = null;
        this.forecastingChart = null;
        this.searchDebounceTimer = null;
    }

    /**
     * Initializes the controller, binds DOM events, and loads initial audit data.
     */
    init() {
        if (typeof document === "undefined") return;

        this.bindCategoryTabs();
        this.bindControls();
        this.bindModals();
        this.bindGlobalRefresh();

        // Load initial summary and active list
        this.loadSummaryMetrics();
        this.loadDetectionHistory();
        this.loadForecastingHistory();
    }

    // -------------------------------------------------------------------------
    // Event Bindings
    // -------------------------------------------------------------------------

    bindCategoryTabs() {
        const tabDet = document.getElementById("tab-history-detection");
        const tabFc = document.getElementById("tab-history-forecasting");
        const panelDet = document.getElementById("panel-history-detection");
        const panelFc = document.getElementById("panel-history-forecasting");

        if (!tabDet || !tabFc || !panelDet || !panelFc) return;

        tabDet.addEventListener("click", () => {
            this.activeCategory = "detection";
            tabDet.classList.add("active");
            tabFc.classList.remove("active");
            panelDet.classList.add("active");
            panelFc.classList.remove("active");
        });

        tabFc.addEventListener("click", () => {
            this.activeCategory = "forecasting";
            tabFc.classList.add("active");
            tabDet.classList.remove("active");
            panelFc.classList.add("active");
            panelDet.classList.remove("active");
        });
    }

    bindControls() {
        // Detection Controls
        const detSearch = document.getElementById("detection-search");
        const detStatus = document.getElementById("detection-status-filter");
        const detLimit = document.getElementById("detection-limit-select");
        const detReset = document.getElementById("btn-detection-reset");
        const detRetry = document.getElementById("btn-detection-retry");
        const detPrev = document.getElementById("detection-prev-btn");
        const detNext = document.getElementById("detection-next-btn");

        if (detSearch) {
            detSearch.addEventListener("input", (e) => {
                clearTimeout(this.searchDebounceTimer);
                this.searchDebounceTimer = setTimeout(() => {
                    this.detectionState.search = e.target.value.trim();
                    this.detectionState.page = 1;
                    this.loadDetectionHistory();
                }, 300);
            });
        }

        if (detStatus) {
            detStatus.addEventListener("change", (e) => {
                this.detectionState.status = e.target.value;
                this.detectionState.page = 1;
                this.loadDetectionHistory();
            });
        }

        if (detLimit) {
            detLimit.addEventListener("change", (e) => {
                this.detectionState.limit = parseInt(e.target.value, 10) || 20;
                this.detectionState.page = 1;
                this.loadDetectionHistory();
            });
        }

        if (detReset) {
            detReset.addEventListener("click", () => {
                if (detSearch) detSearch.value = "";
                if (detStatus) detStatus.value = "ALL";
                if (detLimit) detLimit.value = "20";
                this.detectionState.search = "";
                this.detectionState.status = "ALL";
                this.detectionState.limit = 20;
                this.detectionState.page = 1;
                this.loadDetectionHistory();
            });
        }

        if (detRetry) {
            detRetry.addEventListener("click", () => this.loadDetectionHistory());
        }

        if (detPrev) {
            detPrev.addEventListener("click", () => {
                if (this.detectionState.page > 1) {
                    this.detectionState.page--;
                    this.loadDetectionHistory();
                }
            });
        }

        if (detNext) {
            detNext.addEventListener("click", () => {
                if (this.detectionState.page < this.detectionState.totalPages) {
                    this.detectionState.page++;
                    this.loadDetectionHistory();
                }
            });
        }

        // Forecasting Controls
        const fcSearch = document.getElementById("forecasting-search");
        const fcStatus = document.getElementById("forecasting-status-filter");
        const fcLimit = document.getElementById("forecasting-limit-select");
        const fcReset = document.getElementById("btn-forecasting-reset");
        const fcRetry = document.getElementById("btn-forecasting-retry");
        const fcPrev = document.getElementById("forecasting-prev-btn");
        const fcNext = document.getElementById("forecasting-next-btn");

        if (fcSearch) {
            fcSearch.addEventListener("input", (e) => {
                clearTimeout(this.searchDebounceTimer);
                this.searchDebounceTimer = setTimeout(() => {
                    this.forecastingState.search = e.target.value.trim();
                    this.forecastingState.page = 1;
                    this.loadForecastingHistory();
                }, 300);
            });
        }

        if (fcStatus) {
            fcStatus.addEventListener("change", (e) => {
                this.forecastingState.status = e.target.value;
                this.forecastingState.page = 1;
                this.loadForecastingHistory();
            });
        }

        if (fcLimit) {
            fcLimit.addEventListener("change", (e) => {
                this.forecastingState.limit = parseInt(e.target.value, 10) || 20;
                this.forecastingState.page = 1;
                this.loadForecastingHistory();
            });
        }

        if (fcReset) {
            fcReset.addEventListener("click", () => {
                if (fcSearch) fcSearch.value = "";
                if (fcStatus) fcStatus.value = "ALL";
                if (fcLimit) fcLimit.value = "20";
                this.forecastingState.search = "";
                this.forecastingState.status = "ALL";
                this.forecastingState.limit = 20;
                this.forecastingState.page = 1;
                this.loadForecastingHistory();
            });
        }

        if (fcRetry) {
            fcRetry.addEventListener("click", () => this.loadForecastingHistory());
        }

        if (fcPrev) {
            fcPrev.addEventListener("click", () => {
                if (this.forecastingState.page > 1) {
                    this.forecastingState.page--;
                    this.loadForecastingHistory();
                }
            });
        }

        if (fcNext) {
            fcNext.addEventListener("click", () => {
                if (this.forecastingState.page < this.forecastingState.totalPages) {
                    this.forecastingState.page++;
                    this.loadForecastingHistory();
                }
            });
        }

        // Table Action Delegation
        const detBody = document.getElementById("detection-table-body");
        if (detBody) {
            detBody.addEventListener("click", (e) => {
                const btnView = e.target.closest(".btn-view-det");
                const btnDel = e.target.closest(".btn-delete-det");

                if (btnView) {
                    const sid = btnView.getAttribute("data-id");
                    if (sid) this.openDetectionModal(sid);
                } else if (btnDel) {
                    const sid = btnDel.getAttribute("data-id");
                    const fn = btnDel.getAttribute("data-file") || sid;
                    if (sid) this.openDeleteConfirmModal("detection", sid, fn);
                }
            });
        }

        const fcBody = document.getElementById("forecasting-table-body");
        if (fcBody) {
            fcBody.addEventListener("click", (e) => {
                const btnView = e.target.closest(".btn-view-fc");
                const btnDel = e.target.closest(".btn-delete-fc");

                if (btnView) {
                    const sid = btnView.getAttribute("data-id");
                    if (sid) this.openForecastingModal(sid);
                } else if (btnDel) {
                    const sid = btnDel.getAttribute("data-id");
                    const fn = btnDel.getAttribute("data-file") || sid;
                    if (sid) this.openDeleteConfirmModal("forecasting", sid, fn);
                }
            });
        }
    }

    bindModals() {
        // Detection Modal Close
        const detModal = document.getElementById("detection-detail-modal");
        const btnCloseDetX = document.getElementById("btn-close-det-modal");
        const btnCloseDetFooter = document.getElementById("btn-close-det-modal-footer");

        const closeDet = () => {
            if (detModal) detModal.style.display = "none";
            if (this.detectionChart) {
                this.detectionChart.destroy();
                this.detectionChart = null;
            }
        };

        if (btnCloseDetX) btnCloseDetX.addEventListener("click", closeDet);
        if (btnCloseDetFooter) btnCloseDetFooter.addEventListener("click", closeDet);

        // Forecasting Modal Close
        const fcModal = document.getElementById("forecasting-detail-modal");
        const btnCloseFcX = document.getElementById("btn-close-fc-modal");
        const btnCloseFcFooter = document.getElementById("btn-close-fc-modal-footer");

        const closeFc = () => {
            if (fcModal) fcModal.style.display = "none";
            if (this.forecastingChart) {
                this.forecastingChart.destroy();
                this.forecastingChart = null;
            }
        };

        if (btnCloseFcX) btnCloseFcX.addEventListener("click", closeFc);
        if (btnCloseFcFooter) btnCloseFcFooter.addEventListener("click", closeFc);

        // Delete Modal
        const delModal = document.getElementById("delete-confirm-modal");
        const btnCancelDel = document.getElementById("btn-cancel-delete");
        const btnConfirmDel = document.getElementById("btn-confirm-delete");

        const closeDel = () => {
            if (delModal) delModal.style.display = "none";
            this.pendingDeletion = null;
        };

        if (btnCancelDel) btnCancelDel.addEventListener("click", closeDel);
        if (btnConfirmDel) {
            btnConfirmDel.addEventListener("click", () => {
                if (this.pendingDeletion) {
                    this.executeDelete(this.pendingDeletion.category, this.pendingDeletion.sessionId);
                }
            });
        }

        // Close on Escape or Backdrop Click
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                closeDet();
                closeFc();
                closeDel();
            }
        });

        [detModal, fcModal, delModal].forEach(modal => {
            if (modal) {
                modal.addEventListener("click", (e) => {
                    if (e.target === modal) {
                        closeDet();
                        closeFc();
                        closeDel();
                    }
                });
            }
        });
    }

    bindGlobalRefresh() {
        const btnRefresh = document.getElementById("btn-refresh-history");
        if (btnRefresh) {
            btnRefresh.addEventListener("click", () => {
                this.loadSummaryMetrics();
                if (this.activeCategory === "detection") {
                    this.loadDetectionHistory();
                } else {
                    this.loadForecastingHistory();
                }
            });
        }
    }

    // -------------------------------------------------------------------------
    // Data Loading & Rendering
    // -------------------------------------------------------------------------

    async loadSummaryMetrics() {
        try {
            const res = await fetch("/api/history/summary");
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const summary = parseHistorySummary(data);

            const elDetSess = document.getElementById("summary-det-sessions");
            const elFcSess = document.getElementById("summary-fc-sessions");
            const elFlows = document.getElementById("summary-total-flows");
            const elAttackWin = document.getElementById("summary-total-attack-windows");
            const elThreats = document.getElementById("summary-total-threats");
            const badgeDet = document.getElementById("badge-det-count");
            const badgeFc = document.getElementById("badge-fc-count");

            if (elDetSess) elDetSess.textContent = formatNumber(summary.detSessions);
            if (elFcSess) elFcSess.textContent = formatNumber(summary.fcSessions);
            if (elFlows) elFlows.textContent = formatNumber(summary.totalFlows);
            if (elAttackWin) elAttackWin.textContent = formatNumber(summary.totalAttackWindows);
            if (elThreats) elThreats.textContent = formatNumber(summary.totalThreats);
            if (badgeDet) badgeDet.textContent = summary.detSessions;
            if (badgeFc) badgeFc.textContent = summary.fcSessions;

        } catch (err) {
            console.warn("Failed to load history summary:", err);
        }
    }

    async loadDetectionHistory() {
        const state = this.detectionState;
        const loading = document.getElementById("detection-loading");
        const error = document.getElementById("detection-error");
        const empty = document.getElementById("detection-empty");
        const tableCard = document.getElementById("detection-table-card");
        const countInfo = document.getElementById("detection-count-info");
        const tbody = document.getElementById("detection-table-body");
        const pagination = document.getElementById("detection-pagination");
        const pageInd = document.getElementById("detection-page-indicator");
        const prevBtn = document.getElementById("detection-prev-btn");
        const nextBtn = document.getElementById("detection-next-btn");

        if (loading) loading.style.display = "block";
        if (error) error.style.display = "none";
        if (empty) empty.style.display = "none";
        if (tableCard) tableCard.style.display = "none";
        if (countInfo) countInfo.textContent = "Loading sessions...";

        try {
            const params = new URLSearchParams({
                page: state.page,
                limit: state.limit,
                status: state.status
            });
            if (state.search) params.append("search", state.search);

            const res = await fetch(`/api/history/detection?${params.toString()}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();

            if (data.status !== "success") throw new Error(data.message || "API error");

            state.totalRecords = data.total_records || 0;
            state.totalPages = data.total_pages || 1;

            const slice = calculatePaginationSlice(state.page, state.limit, state.totalRecords);

            if (countInfo) {
                countInfo.textContent = state.totalRecords > 0
                    ? `Showing ${slice.startIndex}-${slice.endIndex} of ${formatNumber(state.totalRecords)} sessions`
                    : "0 sessions found";
            }

            if (state.totalRecords === 0) {
                if (loading) loading.style.display = "none";
                if (empty) empty.style.display = "block";
                return;
            }

            // Render Rows
            if (tbody) {
                tbody.innerHTML = (data.records || []).map(r => {
                    const sid = escapeHTML(r.session_id);
                    const fn = escapeHTML(r.filename || "unknown.csv");
                    const ts = escapeHTML(formatTimestamp(r.timestamp));
                    const totalFlows = formatNumber(r.total_flows);
                    const benign = formatNumber(r.benign_count);
                    const threats = formatNumber(r.malicious_count);
                    const rate = formatRatePercent(r.attack_rate);
                    const topAttack = escapeHTML(r.top_attack_type || "NONE");
                    const statusBadge = getStatusBadgeHTML(r.analysis_status, r.malicious_count, false);

                    return `
                        <tr>
                            <td class="font-mono text-muted" style="font-size: 0.8rem;">${ts}</td>
                            <td>
                                <div style="font-weight: 600;">${fn}</div>
                                <div class="font-mono text-muted" style="font-size: 0.75rem;">${sid}</div>
                            </td>
                            <td class="text-right font-mono">${totalFlows}</td>
                            <td class="text-right font-mono text-success">${benign}</td>
                            <td class="text-right font-mono text-danger">${threats}</td>
                            <td class="text-right font-mono">${rate}</td>
                            <td><span class="badge ${topAttack !== 'NONE' && topAttack !== 'BENIGN' ? 'badge-attack' : 'badge-secondary'}">${topAttack}</span></td>
                            <td>${statusBadge}</td>
                            <td class="text-center" style="white-space: nowrap;">
                                <button class="btn-action-icon btn-view-det" data-id="${sid}" title="View session details">
                                    <span>🔍</span> View
                                </button>
                                <button class="btn-action-icon btn-action-danger btn-delete-det" data-id="${sid}" data-file="${fn}" title="Delete session">
                                    <span>🗑️</span>
                                </button>
                            </td>
                        </tr>
                    `;
                }).join("");
            }

            // Update Pagination
            if (pagination) {
                pagination.style.display = state.totalPages > 1 ? "flex" : "none";
            }
            if (pageInd) {
                pageInd.textContent = `Page ${state.page} of ${state.totalPages}`;
            }
            if (prevBtn) prevBtn.disabled = state.page <= 1;
            if (nextBtn) nextBtn.disabled = state.page >= state.totalPages;

            if (loading) loading.style.display = "none";
            if (tableCard) tableCard.style.display = "block";

        } catch (err) {
            console.error("Failed to load detection history:", err);
            if (loading) loading.style.display = "none";
            if (error) {
                error.style.display = "flex";
                const errText = document.getElementById("detection-error-text");
                if (errText) errText.textContent = `Error loading detection records: ${err.message}`;
            }
        }
    }

    async loadForecastingHistory() {
        const state = this.forecastingState;
        const loading = document.getElementById("forecasting-loading");
        const error = document.getElementById("forecasting-error");
        const empty = document.getElementById("forecasting-empty");
        const tableCard = document.getElementById("forecasting-table-card");
        const countInfo = document.getElementById("forecasting-count-info");
        const tbody = document.getElementById("forecasting-table-body");
        const pagination = document.getElementById("forecasting-pagination");
        const pageInd = document.getElementById("forecasting-page-indicator");
        const prevBtn = document.getElementById("forecasting-prev-btn");
        const nextBtn = document.getElementById("forecasting-next-btn");

        if (loading) loading.style.display = "block";
        if (error) error.style.display = "none";
        if (empty) empty.style.display = "none";
        if (tableCard) tableCard.style.display = "none";
        if (countInfo) countInfo.textContent = "Loading sessions...";

        try {
            const params = new URLSearchParams({
                page: state.page,
                limit: state.limit,
                status: state.status
            });
            if (state.search) params.append("search", state.search);

            const res = await fetch(`/api/history/forecasting?${params.toString()}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();

            if (data.status !== "success") throw new Error(data.message || "API error");

            state.totalRecords = data.total_records || 0;
            state.totalPages = data.total_pages || 1;

            const slice = calculatePaginationSlice(state.page, state.limit, state.totalRecords);

            if (countInfo) {
                countInfo.textContent = state.totalRecords > 0
                    ? `Showing ${slice.startIndex}-${slice.endIndex} of ${formatNumber(state.totalRecords)} sessions`
                    : "0 sessions found";
            }

            if (state.totalRecords === 0) {
                if (loading) loading.style.display = "none";
                if (empty) empty.style.display = "block";
                return;
            }

            // Render Rows
            if (tbody) {
                tbody.innerHTML = (data.records || []).map(r => {
                    const sid = escapeHTML(r.session_id);
                    const fn = escapeHTML(r.filename || "unknown.csv");
                    const ts = escapeHTML(formatTimestamp(r.timestamp));
                    const flows = formatNumber(r.input_flows);
                    const wins = formatNumber(r.windows_aggregated);
                    const samples = formatNumber(r.valid_samples);
                    const attackWins = formatNumber(r.attack_windows);
                    const winRate = formatRatePercent(r.attack_window_rate);
                    const score = formatScorePercent(r.latest_decision_score);
                    const statusBadge = getStatusBadgeHTML(r.analysis_status, r.attack_windows, true);

                    return `
                        <tr>
                            <td class="font-mono text-muted" style="font-size: 0.8rem;">${ts}</td>
                            <td>
                                <div style="font-weight: 600;">${fn}</div>
                                <div class="font-mono text-muted" style="font-size: 0.75rem;">${sid}</div>
                            </td>
                            <td class="text-right font-mono">${flows}</td>
                            <td class="text-right font-mono">${wins}</td>
                            <td class="text-right font-mono">${samples}</td>
                            <td class="text-right font-mono text-danger">${attackWins}</td>
                            <td class="text-right font-mono">${winRate}</td>
                            <td class="text-right font-mono text-cyber">${score}</td>
                            <td>${statusBadge}</td>
                            <td class="text-center" style="white-space: nowrap;">
                                <button class="btn-action-icon btn-view-fc" data-id="${sid}" title="View forecast timeline">
                                    <span>⏱️</span> Timeline
                                </button>
                                <button class="btn-action-icon btn-action-danger btn-delete-fc" data-id="${sid}" data-file="${fn}" title="Delete session">
                                    <span>🗑️</span>
                                </button>
                            </td>
                        </tr>
                    `;
                }).join("");
            }

            // Update Pagination
            if (pagination) {
                pagination.style.display = state.totalPages > 1 ? "flex" : "none";
            }
            if (pageInd) {
                pageInd.textContent = `Page ${state.page} of ${state.totalPages}`;
            }
            if (prevBtn) prevBtn.disabled = state.page <= 1;
            if (nextBtn) nextBtn.disabled = state.page >= state.totalPages;

            if (loading) loading.style.display = "none";
            if (tableCard) tableCard.style.display = "block";

        } catch (err) {
            console.error("Failed to load forecasting history:", err);
            if (loading) loading.style.display = "none";
            if (error) {
                error.style.display = "flex";
                const errText = document.getElementById("forecasting-error-text");
                if (errText) errText.textContent = `Error loading forecasting records: ${err.message}`;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Detail Inspection Modals
    // -------------------------------------------------------------------------

    async openDetectionModal(sessionId) {
        const modal = document.getElementById("detection-detail-modal");
        if (!modal) return;

        modal.style.display = "flex";

        const titleEl = document.getElementById("det-modal-title");
        const sidEl = document.getElementById("det-modal-session-id");
        const capBanner = document.getElementById("det-capping-banner");
        const totalEl = document.getElementById("det-modal-total-flows");
        const benignEl = document.getElementById("det-modal-benign");
        const malEl = document.getElementById("det-modal-malicious");
        const rateEl = document.getElementById("det-modal-rate");
        const topEl = document.getElementById("det-modal-top-attack");
        const modelEl = document.getElementById("det-modal-model-id");
        const badgeCount = document.getElementById("det-threats-count-badge");
        const threatsTbody = document.getElementById("det-threats-table-body");

        if (titleEl) titleEl.textContent = "🔍 Loading Detection Session...";
        if (sidEl) sidEl.textContent = sessionId;
        if (capBanner) capBanner.style.display = "none";
        if (threatsTbody) threatsTbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">Loading threat records...</td></tr>';

        try {
            const res = await fetch(`/api/history/detection/${encodeURIComponent(sessionId)}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const s = data.session;

            if (titleEl) titleEl.textContent = `🔍 Detection Session: ${escapeHTML(s.filename || sessionId)}`;
            if (sidEl) sidEl.textContent = `Session ID: ${escapeHTML(s.session_id)} | Recorded: ${formatTimestamp(s.timestamp)}`;
            if (totalEl) totalEl.textContent = formatNumber(s.total_flows);
            if (benignEl) benignEl.textContent = formatNumber(s.benign_count);
            if (malEl) malEl.textContent = formatNumber(s.malicious_count);
            if (rateEl) rateEl.textContent = formatRatePercent(s.attack_rate);
            if (topEl) topEl.textContent = escapeHTML(s.top_attack_type || "NONE");
            if (modelEl) modelEl.textContent = escapeHTML(s.model_identification || "Random Forest (70 Features)");

            // Capping disclosure
            if (capBanner) {
                capBanner.style.display = s.threats_capped ? "flex" : "none";
            }

            // Render Doughnut Chart
            this.renderDetectionChart(s.class_distribution);

            // Render Flagged Threats Table
            const threats = Array.isArray(s.threat_records) ? s.threat_records : [];
            if (badgeCount) badgeCount.textContent = `${threats.length} stored threat records`;

            if (threatsTbody) {
                if (threats.length === 0) {
                    threatsTbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No flagged threat flows in this session (100% clean benign capture).</td></tr>';
                } else {
                    threatsTbody.innerHTML = threats.map(t => {
                        const idx = escapeHTML(t.flow_index);
                        const label = escapeHTML(t.predicted_label);
                        const conf = formatScorePercent(t.confidence);

                        let altsStr = "--";
                        if (Array.isArray(t.top_alternatives) && t.top_alternatives.length > 0) {
                            altsStr = t.top_alternatives
                                .map(a => `${escapeHTML(a.class)} (${formatScorePercent(a.prob)})`)
                                .join(", ");
                        }

                        return `
                            <tr>
                                <td class="font-mono">#${idx}</td>
                                <td><span class="badge badge-attack">${label}</span></td>
                                <td class="text-right font-mono">${conf}</td>
                                <td class="text-muted" style="font-size: 0.8rem;">${altsStr}</td>
                            </tr>
                        `;
                    }).join("");
                }
            }

        } catch (err) {
            console.error("Error loading detection session detail:", err);
            if (titleEl) titleEl.textContent = "⚠️ Error Loading Session Detail";
            if (threatsTbody) threatsTbody.innerHTML = `<tr><td colspan="4" class="text-center text-danger">Failed to load session details: ${escapeHTML(err.message)}</td></tr>`;
        }
    }

    renderDetectionChart(classDistribution) {
        if (typeof Chart === "undefined") return;
        const canvas = document.getElementById("chart-detection-dist");
        if (!canvas) return;

        if (this.detectionChart) {
            this.detectionChart.destroy();
            this.detectionChart = null;
        }

        const chartData = prepareDetectionDoughnutData(classDistribution);

        this.detectionChart = new Chart(canvas, {
            type: "doughnut",
            data: chartData,
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "right",
                        labels: {
                            color: "#94a3b8",
                            boxWidth: 12,
                            font: { size: 11 }
                        }
                    },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                const val = ctx.raw || 0;
                                const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                                const pct = total > 0 ? ((val / total) * 100).toFixed(2) : "0.00";
                                return ` ${ctx.label}: ${val.toLocaleString()} (${pct}%)`;
                            }
                        }
                    }
                }
            }
        });
    }

    async openForecastingModal(sessionId) {
        const modal = document.getElementById("forecasting-detail-modal");
        if (!modal) return;

        modal.style.display = "flex";

        const titleEl = document.getElementById("fc-modal-title");
        const sidEl = document.getElementById("fc-modal-session-id");
        const inWinEl = document.getElementById("fc-modal-input-window");
        const tgtWinEl = document.getElementById("fc-modal-target-window");
        const flowsEl = document.getElementById("fc-modal-flows");
        const winsEl = document.getElementById("fc-modal-windows");
        const samplesEl = document.getElementById("fc-modal-samples");
        const alertWinsEl = document.getElementById("fc-modal-alert-windows");
        const scoreEl = document.getElementById("fc-modal-latest-score");
        const modelEl = document.getElementById("fc-modal-model-id");
        const badgeCount = document.getElementById("fc-windows-count-badge");
        const windowsTbody = document.getElementById("fc-windows-table-body");

        if (titleEl) titleEl.textContent = "⏱️ Loading Forecasting Timeline...";
        if (sidEl) sidEl.textContent = sessionId;
        if (windowsTbody) windowsTbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">Loading 60-second window records...</td></tr>';

        try {
            const res = await fetch(`/api/history/forecasting/${encodeURIComponent(sessionId)}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const s = data.session;

            if (titleEl) titleEl.textContent = `⏱️ Forecasting Timeline: ${escapeHTML(s.filename || sessionId)}`;
            if (sidEl) sidEl.textContent = `Session ID: ${escapeHTML(s.session_id)} | Recorded: ${formatTimestamp(s.timestamp)}`;
            if (inWinEl) inWinEl.textContent = `${formatTimestamp(s.latest_input_start)} → ${formatTimestamp(s.latest_input_end)}`;
            if (tgtWinEl) tgtWinEl.textContent = `${formatTimestamp(s.latest_target_start)} → ${formatTimestamp(s.latest_target_end)} (+60s to +120s)`;
            if (flowsEl) flowsEl.textContent = formatNumber(s.input_flows);
            if (winsEl) winsEl.textContent = formatNumber(s.windows_aggregated);
            if (samplesEl) samplesEl.textContent = formatNumber(s.valid_samples);
            if (alertWinsEl) alertWinsEl.textContent = formatNumber(s.attack_windows);
            if (scoreEl) scoreEl.textContent = formatScorePercent(s.latest_decision_score);
            if (modelEl) modelEl.textContent = escapeHTML(s.model_identification || "Balanced RF (29 Features)");

            // Render Timeline Chart
            const windowRecords = Array.isArray(s.window_records) ? s.window_records : [];
            this.renderForecastingChart(windowRecords, s.applied_threshold || 0.12);

            // Render Window Records Table
            if (badgeCount) badgeCount.textContent = `${windowRecords.length} audited window records`;

            if (windowsTbody) {
                if (windowRecords.length === 0) {
                    windowsTbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">No temporal window records logged in this session.</td></tr>';
                } else {
                    windowsTbody.innerHTML = windowRecords.map(w => {
                        const idx = escapeHTML(w.window_index);
                        const inTs = escapeHTML(formatTimestamp(w.window_timestamp));
                        const tgtStart = escapeHTML(formatTimestamp(w.target_window_start));
                        const tgtEnd = escapeHTML(formatTimestamp(w.target_window_end));
                        const scoreVal = typeof w.model_decision_score === "number" ? w.model_decision_score : Number(w.attack_probability);
                        const scoreStr = formatScorePercent(scoreVal);
                        const isAlert = Boolean(w.attack_forecast);
                        const outcomeBadge = isAlert
                            ? '<span class="badge badge-attack">ATTACK FORECAST</span>'
                            : '<span class="badge badge-benign">NORMAL</span>';

                        return `
                            <tr>
                                <td class="font-mono">W_${idx}</td>
                                <td class="font-mono text-muted" style="font-size: 0.8rem;">${inTs}</td>
                                <td class="font-mono" style="font-size: 0.8rem;">${tgtStart} &rarr; ${tgtEnd}</td>
                                <td class="text-right font-mono text-cyber">${scoreStr}</td>
                                <td class="text-right font-mono text-muted">&theta; = 0.12</td>
                                <td>${outcomeBadge}</td>
                            </tr>
                        `;
                    }).join("");
                }
            }

        } catch (err) {
            console.error("Error loading forecasting session detail:", err);
            if (titleEl) titleEl.textContent = "⚠️ Error Loading Timeline Detail";
            if (windowsTbody) windowsTbody.innerHTML = `<tr><td colspan="6" class="text-center text-danger">Failed to load timeline records: ${escapeHTML(err.message)}</td></tr>`;
        }
    }

    renderForecastingChart(windowRecords, threshold = 0.12) {
        if (typeof Chart === "undefined") return;
        const canvas = document.getElementById("chart-forecasting-timeline");
        if (!canvas) return;

        if (this.forecastingChart) {
            this.forecastingChart.destroy();
            this.forecastingChart = null;
        }

        const chartData = prepareForecastingTimelineData(windowRecords, threshold);

        this.forecastingChart = new Chart(canvas, {
            type: "line",
            data: chartData,
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: {
                        ticks: { color: "#94a3b8", maxRotation: 45, font: { size: 10 } },
                        grid: { color: "rgba(255, 255, 255, 0.05)" }
                    },
                    y: {
                        min: 0,
                        max: 1.0,
                        ticks: {
                            color: "#94a3b8",
                            callback: function (val) { return (val * 100).toFixed(0) + "%"; }
                        },
                        grid: { color: "rgba(255, 255, 255, 0.05)" }
                    }
                },
                plugins: {
                    legend: {
                        position: "top",
                        labels: { color: "#94a3b8", font: { size: 11 } }
                    },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                return ` ${ctx.dataset.label}: ${(ctx.raw * 100).toFixed(2)}%`;
                            }
                        }
                    }
                }
            }
        });
    }

    // -------------------------------------------------------------------------
    // Cascading Deletion
    // -------------------------------------------------------------------------

    openDeleteConfirmModal(category, sessionId, filename) {
        const modal = document.getElementById("delete-confirm-modal");
        const msgEl = document.getElementById("delete-confirm-message");
        if (!modal || !msgEl) return;

        this.pendingDeletion = { category, sessionId, filename };
        const catName = category === "detection" ? "Detection Session" : "Forecasting Session";

        msgEl.innerHTML = `Are you sure you want to permanently delete the ${escapeHTML(catName)} <strong>"${escapeHTML(filename)}"</strong> (${escapeHTML(sessionId)})?`;
        modal.style.display = "flex";
    }

    async executeDelete(category, sessionId) {
        const modal = document.getElementById("delete-confirm-modal");
        const confirmBtn = document.getElementById("btn-confirm-delete");

        if (confirmBtn) {
            confirmBtn.disabled = true;
            confirmBtn.textContent = "Deleting...";
        }

        try {
            const res = await fetch(`/api/history/${encodeURIComponent(category)}/${encodeURIComponent(sessionId)}`, {
                method: "DELETE"
            });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);

            // Success: close modal, refresh summary and tables
            if (modal) modal.style.display = "none";
            this.pendingDeletion = null;

            this.loadSummaryMetrics();
            if (category === "detection") {
                this.loadDetectionHistory();
            } else {
                this.loadForecastingHistory();
            }

        } catch (err) {
            console.error("Delete operation failed:", err);
            alert(`Failed to delete session: ${err.message}`);
        } finally {
            if (confirmBtn) {
                confirmBtn.disabled = false;
                confirmBtn.textContent = "Delete Session";
            }
        }
    }
}

// Auto-instantiate when running in browser DOM
if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
        const controller = new HistoryController();
        controller.init();
        window.historyController = controller;
    });
}

// Export for Node.js unit tests
if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        escapeHTML,
        formatNumber,
        formatScorePercent,
        formatRatePercent,
        formatTimestamp,
        calculatePaginationSlice,
        getStatusBadgeHTML,
        parseHistorySummary,
        prepareDetectionDoughnutData,
        prepareForecastingTimelineData,
        HistoryController
    };
}
