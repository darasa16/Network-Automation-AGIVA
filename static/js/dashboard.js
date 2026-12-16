let cpuMemChart = null;
let trafficChart = null;
let cpuMemTimelineNav = null;
let trafficTimelineNav = null;
let lastDashboardHistory = null;
let currentDashboardRange = 'live';
let isRangeJustChanged = false;
let offlineToastShown = false;
let isPrefetchingRanges = false;
let isStatusPollInFlight = false;
let statusPollController = null;
let isTopClientsInFlight = false;
let topClientsController = null;
const MAX_CHART_POINTS = 18;

const STORAGE_KEYS = {
    DASHBOARD_DATA: 'agiva_dashboard_latest_data',
    CHART_PREFIX: 'agiva_chart_history_',
    WAN_PREFIX: 'agiva_wan_history_',
    LAST_UPDATED: 'agiva_dashboard_last_updated'
};

// Save latest dashboard state and chart caches to localStorage.
function saveDashboardDataToStorage(data) {
    if (!data) return;
    try {
        const payload = {
            summary: data.summary,
            metrics: data.metrics,
            wan: data.wan,
            devices: data.devices,
            alerts: data.alerts,
            timestamp: data.timestamp || new Date().toTimeString().split(' ')[0],
            savedAt: new Date().toISOString()
        };
        localStorage.setItem(STORAGE_KEYS.DASHBOARD_DATA, JSON.stringify(payload));
        localStorage.setItem(STORAGE_KEYS.LAST_UPDATED, payload.savedAt);

        if (data.history) {
            saveChartHistoryToStorage(data.range || currentDashboardRange, data.history);
        }
        if (data.wan_history) {
            saveWanHistoryToStorage(data.range || currentDashboardRange, data.wan_history);
        }
    } catch (e) {
        console.warn('Failed to save dashboard cache to localStorage:', e);
    }
}

// Save WAN chart history for a time range to localStorage.
function saveWanHistoryToStorage(range, history) {
    if (!history || !history.labels || history.labels.length === 0) return;
    try {
        localStorage.setItem(STORAGE_KEYS.WAN_PREFIX + range, JSON.stringify(history));
    } catch (e) {
        console.warn('Failed to save WAN chart cache:', e);
    }
}

// Load cached WAN chart history for a time range from localStorage.
function loadWanHistoryFromStorage(range) {
    try {
        const raw = localStorage.getItem(STORAGE_KEYS.WAN_PREFIX + range);
        if (raw) return JSON.parse(raw);
        const liveRaw = localStorage.getItem(STORAGE_KEYS.WAN_PREFIX + 'live');
        if (liveRaw) return JSON.parse(liveRaw);
    } catch (e) {
        console.warn('Error reading localStorage WAN chart:', e);
    }
    return null;
}

// Save aggregated chart history for a time range to localStorage.
function saveChartHistoryToStorage(range, history) {
    if (!history || !history.labels || history.labels.length === 0) return;
    try {
        localStorage.setItem(STORAGE_KEYS.CHART_PREFIX + range, JSON.stringify(history));
    } catch (e) {
        console.warn('Failed to save chart cache:', e);
    }
}

// Load latest cached dashboard payload from localStorage.
function loadDashboardDataFromStorage() {
    try {
        const raw = localStorage.getItem(STORAGE_KEYS.DASHBOARD_DATA);
        if (raw) return JSON.parse(raw);
    } catch (e) {
        console.warn('Error reading localStorage dashboard:', e);
    }
    return null;
}

// Load cached chart history for a time range from localStorage.
function loadChartHistoryFromStorage(range) {
    try {
        const raw = localStorage.getItem(STORAGE_KEYS.CHART_PREFIX + range);
        if (raw) return JSON.parse(raw);

        const liveRaw = localStorage.getItem(STORAGE_KEYS.CHART_PREFIX + 'live');
        if (liveRaw) return JSON.parse(liveRaw);
    } catch (e) {
        console.warn('Error reading localStorage chart:', e);
    }
    return null;
}

// Prefetch historical chart ranges (1h, 12h, 24h) into localStorage.
async function prefetchHistoricalRanges() {
    if (isPrefetchingRanges) return;
    isPrefetchingRanges = true;
    const ranges = ['1h', '12h', '24h'];
    for (const r of ranges) {
        if (!localStorage.getItem(STORAGE_KEYS.CHART_PREFIX + r)) {
            try {
                const res = await fetch(`/api/status?range=${encodeURIComponent(r)}`, { cache: 'no-store' });
                if (res.ok) {
                    const data = await res.json();
                    if (data && data.history) {
                        saveChartHistoryToStorage(r, data.history);
                    }
                    if (data && data.wan_history) {
                        saveWanHistoryToStorage(r, data.wan_history);
                    }
                }
            } catch (e) {
            }
        }
    }
}

// Unregister stale service workers and clear browser caches.
function cleanupServiceWorker() {
    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.getRegistrations().then(registrations => {
            for (const r of registrations) {
                r.unregister();
            }
        });
    }
    if ('caches' in window) {
        caches.keys().then(keys => keys.forEach(k => caches.delete(k)));
    }
}

// Restore dashboard KPIs and table from cache when initial DOM is empty.
function restoreDashboardFromStorageIfEmpty() {
    const cachedData = loadDashboardDataFromStorage();
    if (!cachedData) return;

    const kpiTot = document.getElementById('kpiTotal');
    const tbody = document.getElementById('deviceTableBody');
    const isEmptyTable = !tbody || tbody.children.length === 0 || (tbody.children.length === 1 && tbody.children[0].textContent.includes('No devices'));

    if (isEmptyTable || (kpiTot && (kpiTot.textContent === '0' || !kpiTot.textContent.trim()))) {
        updateDashboardView(cachedData);
    }
}

document.addEventListener('DOMContentLoaded', () => {
    initCharts();
    initTimeRangeSelector();
    setupTableFilters();
    setupWanActions();
    initAlertsSidebarSync();

    restoreDashboardFromStorageIfEmpty();

    cleanupServiceWorker();

    pollRealtimeStatus();

    setInterval(() => pollRealtimeStatus({ fromInterval: true }), 5000);

    setInterval(() => fetchTopClients(true), 10000);
});

// Initialize Chart.js instances and initial dashboard data.
function initCharts() {
    let initData = window.INITIAL_CHART_DATA || { labels: [], cpu: [], mem: [], ingress: [], egress: [] };

    const hasValidInitialData = initData && initData.labels && initData.labels.length > 1;

    if (hasValidInitialData) {
        saveChartHistoryToStorage('live', initData);
    } else {
        const cachedChart = loadChartHistoryFromStorage('live');
        if (cachedChart && cachedChart.labels && cachedChart.labels.length > 0) {
            initData = cachedChart;
        }
    }

    const ctxCpuMem = document.getElementById('cpuMemChart');
    if (ctxCpuMem) {
        const gradientCpu = ctxCpuMem.getContext('2d').createLinearGradient(0, 0, 0, 220);
        gradientCpu.addColorStop(0, 'rgba(6, 182, 212, 0.35)');
        gradientCpu.addColorStop(1, 'rgba(6, 182, 212, 0.0)');

        const gradientMem = ctxCpuMem.getContext('2d').createLinearGradient(0, 0, 0, 220);
        gradientMem.addColorStop(0, 'rgba(249, 115, 22, 0.25)');
        gradientMem.addColorStop(1, 'rgba(249, 115, 22, 0.0)');

        const allInitCpuMem = [...(initData.cpu || []), ...(initData.mem || [])];
        const maxInitCpuMem = allInitCpuMem.length > 0 ? Math.max(...allInitCpuMem) : 0;
        let initialCpuMemMax = 100;
        if (maxInitCpuMem > 100) {
            initialCpuMemMax = Math.ceil((maxInitCpuMem * 1.2) / 10) * 10;
        }

        cpuMemChart = new Chart(ctxCpuMem, {
            type: 'line',
            data: {
                labels: [...(initData.labels || [])],
                datasets: [
                    {
                        label: 'CPU (%)',
                        data: [...(initData.cpu || [])],
                        borderColor: '#06b6d4',
                        backgroundColor: gradientCpu,
                        borderWidth: 2,
                        fill: true,
                        tension: 0.35,
                        pointRadius: 2,
                        pointHoverRadius: 5
                    },
                    {
                        label: 'Memory (%)',
                        data: [...(initData.mem || [])],
                        borderColor: '#f97316',
                        backgroundColor: 'transparent',
                        borderWidth: 2,
                        fill: false,
                        tension: 0.35,
                        pointRadius: 2,
                        pointHoverRadius: 5
                    }
                ]
            },
            options: getCommonChartOptions('%', 0, initialCpuMemMax, 20)
        });
    }

    const ctxTraffic = document.getElementById('trafficChart');
    if (ctxTraffic) {
        const gradientCyan = ctxTraffic.getContext('2d').createLinearGradient(0, 0, 0, 220);
        gradientCyan.addColorStop(0, 'rgba(6, 182, 212, 0.35)');
        gradientCyan.addColorStop(1, 'rgba(6, 182, 212, 0.0)');

        const gradientOrange = ctxTraffic.getContext('2d').createLinearGradient(0, 0, 0, 220);
        gradientOrange.addColorStop(0, 'rgba(249, 115, 22, 0.25)');
        gradientOrange.addColorStop(1, 'rgba(249, 115, 22, 0.0)');

        const allInitTrf = [...(initData.ingress || []), ...(initData.egress || [])];
        const maxInitTrf = allInitTrf.length > 0 ? Math.max(...allInitTrf) : 0;
        let initialTrfMax = 100;
        if (maxInitTrf > 100) {
            initialTrfMax = Math.ceil((maxInitTrf * 1.25) / 10) * 10;
        }

        trafficChart = new Chart(ctxTraffic, {
            type: 'line',
            data: {
                labels: [...(initData.labels || [])],
                datasets: [
                    {
                        label: 'Ingress (Mbps)',
                        data: [...(initData.ingress || [])],
                        borderColor: '#06b6d4',
                        backgroundColor: gradientCyan,
                        borderWidth: 2,
                        fill: true,
                        tension: 0.35,
                        pointRadius: 2,
                        pointHoverRadius: 5
                    },
                    {
                        label: 'Egress (Mbps)',
                        data: [...(initData.egress || [])],
                        borderColor: '#f97316',
                        backgroundColor: gradientOrange,
                        borderWidth: 2,
                        fill: true,
                        tension: 0.35,
                        pointRadius: 2,
                        pointHoverRadius: 5
                    }
                ]
            },
            options: getCommonChartOptions(' Mbps', 0, initialTrfMax)
        });
    }

    if (initData && (initData.labels || []).length > 0) {
        applyChartHistory(initData);
    }

    if (window.INITIAL_WAN_SUMMARY && Object.keys(window.INITIAL_WAN_SUMMARY).length > 0) {
        updateWanCard(window.INITIAL_WAN_SUMMARY);
    }
}

// Build shared Chart.js configuration options for dashboard line charts.
function getCommonChartOptions(unit, minVal = 0, initialMax = 50) {
    return {
        responsive: true,
        maintainAspectRatio: false,
        interaction: {
            mode: 'index',
            intersect: false
        },
        plugins: {
            legend: { display: false },
            tooltip: {
                mode: 'index',
                intersect: false,
                backgroundColor: '#1e293b',
                titleColor: '#f8fafc',
                bodyColor: '#cbd5e1',
                borderColor: '#334155',
                borderWidth: 1,
                padding: 10,
                callbacks: {
                    label: function (context) {
                        return ` ${context.dataset.label}: ${context.parsed.y}${unit}`;
                    }
                }
            }
        },
        scales: {
            x: {
                display: true,
                grid: { color: 'rgba(255, 255, 255, 0.04)' },
                ticks: { color: '#64748b', font: { size: 9.5 }, maxTicksLimit: 6 }
            },
            y: {
                min: minVal,
                suggestedMax: initialMax,
                max: initialMax,
                grid: { color: 'rgba(255, 255, 255, 0.04)' },
                ticks: {
                    color: '#64748b',
                    font: { size: 9.5 },
                    maxTicksLimit: 5,
                    callback: (val) => `${val}${unit}`
                }
            }
        }
    };
}

// Bind click handlers for dashboard time-range selector buttons.
function initTimeRangeSelector() {
    const container = document.getElementById('dashboardTimeRange');
    if (!container) return;
    const buttons = container.querySelectorAll('.time-range-btn');
    buttons.forEach(btn => {
        btn.addEventListener('click', async () => {
            const range = btn.getAttribute('data-range') || 'live';
            if (currentDashboardRange === range) return;
            currentDashboardRange = range;
            isRangeJustChanged = true;
            buttons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');

            const cachedChart = loadChartHistoryFromStorage(range);
            if (cachedChart && cachedChart.labels && cachedChart.labels.length > 0) {
                applyChartHistory(cachedChart);
            }

            await pollRealtimeStatus({ abortPrevious: true });
        });
    });
}

// Apply chart history data and configure timeline navigators per range mode.
function applyChartHistory(history) {
    if (!history) return;
    lastDashboardHistory = history;

    const navCpuEl = document.getElementById('cpuMemTimelineNav');
    const navTrfEl = document.getElementById('trafficTimelineNav');

    if (currentDashboardRange === 'live') {
        if (navCpuEl) navCpuEl.style.display = 'none';
        if (navTrfEl) navTrfEl.style.display = 'none';
        renderDashboardChartsSlice(history, 0, (history.labels || []).length - 1);
        return;
    }

    if (!cpuMemTimelineNav && typeof TimelineNavigator !== 'undefined') {
        cpuMemTimelineNav = new TimelineNavigator({
            containerId: 'cpuMemTimelineNav',
            color: '#06b6d4',
            secondaryColor: '#f97316',
            unit: '%',
            onWindowChange: (startIdx, endIdx) => {
                if (lastDashboardHistory) {
                    renderDashboardChartsSlice(lastDashboardHistory, startIdx, endIdx);
                    if (trafficTimelineNav && !trafficTimelineNav.isDragging) {
                        trafficTimelineNav.updateWindowDOM(cpuMemTimelineNav.startFrac, cpuMemTimelineNav.endFrac);
                    }
                }
            }
        });
    }

    if (!trafficTimelineNav && typeof TimelineNavigator !== 'undefined') {
        trafficTimelineNav = new TimelineNavigator({
            containerId: 'trafficTimelineNav',
            color: '#06b6d4',
            secondaryColor: '#f97316',
            unit: ' Mbps',
            onWindowChange: (startIdx, endIdx) => {
                if (lastDashboardHistory) {
                    renderDashboardChartsSlice(lastDashboardHistory, startIdx, endIdx);
                    if (cpuMemTimelineNav && !cpuMemTimelineNav.isDragging) {
                        cpuMemTimelineNav.updateWindowDOM(trafficTimelineNav.startFrac, trafficTimelineNav.endFrac);
                    }
                }
            }
        });
    }

    if (cpuMemTimelineNav && trafficTimelineNav) {
        const preserveFractions = (cpuMemTimelineNav.isDragging || (cpuMemTimelineNav.fullLabels && cpuMemTimelineNav.fullLabels.length > 0))
            ? { start: cpuMemTimelineNav.startFrac, end: cpuMemTimelineNav.endFrac }
            : null;

        cpuMemTimelineNav.setData(history.labels, history.cpu, history.mem, preserveFractions);
        trafficTimelineNav.setData(history.labels, history.ingress, history.egress, preserveFractions);
    } else {
        renderDashboardChartsSlice(history, 0, (history.labels || []).length - 1);
    }
}

// Render sliced CPU/Memory and Traffic chart datasets with dynamic Y-axis scaling.
function renderDashboardChartsSlice(history, startIdx, endIdx) {
    const allLabels = history.labels || [];
    if (allLabels.length === 0) return;

    const s = Math.max(0, startIdx);
    const e = Math.min(allLabels.length - 1, endIdx);

    const labels = allLabels.slice(s, e + 1);
    const cpuVals = (history.cpu || []).slice(s, e + 1);
    const memVals = (history.mem || []).slice(s, e + 1);
    const inVals = (history.ingress || []).slice(s, e + 1);
    const outVals = (history.egress || []).slice(s, e + 1);

    const visibleCount = labels.length;
    const dynamicPointRadius = visibleCount <= 45 ? 3 : (visibleCount <= 85 ? 1.5 : 0);
    const hoverPointRadius = dynamicPointRadius > 0 ? dynamicPointRadius + 3 : 5;

    if (cpuMemChart) {
        cpuMemChart.data.labels = labels;
        cpuMemChart.data.datasets[0].data = cpuVals;
        cpuMemChart.data.datasets[1].data = memVals;
        cpuMemChart.data.datasets[0].pointRadius = dynamicPointRadius;
        cpuMemChart.data.datasets[1].pointRadius = dynamicPointRadius;
        cpuMemChart.data.datasets[0].pointHoverRadius = hoverPointRadius;
        cpuMemChart.data.datasets[1].pointHoverRadius = hoverPointRadius;

        const allVals = [...cpuVals, ...memVals];
        const maxVal = allVals.length > 0 ? Math.max(...allVals) : 0;
        let yMaxVal = 100;
        if (maxVal > 100) {
            yMaxVal = Math.ceil((maxVal * 1.2) / 10) * 10;
        }

        if (cpuMemChart.options.scales && cpuMemChart.options.scales.y) {
            cpuMemChart.options.scales.y.suggestedMax = yMaxVal;
            cpuMemChart.options.scales.y.max = yMaxVal;
        }
        cpuMemChart.update('none');
    }

    if (trafficChart) {
        trafficChart.data.labels = labels;
        trafficChart.data.datasets[0].data = inVals;
        trafficChart.data.datasets[1].data = outVals;
        trafficChart.data.datasets[0].pointRadius = dynamicPointRadius;
        trafficChart.data.datasets[1].pointRadius = dynamicPointRadius;
        trafficChart.data.datasets[0].pointHoverRadius = hoverPointRadius;
        trafficChart.data.datasets[1].pointHoverRadius = hoverPointRadius;

        const allTraffic = [...inVals, ...outVals];
        const maxTrf = allTraffic.length > 0 ? Math.max(...allTraffic) : 0;
        let dynamicTrfMax = 100;
        if (maxTrf > 100) {
            dynamicTrfMax = Math.ceil((maxTrf * 1.25) / 10) * 10;
        }

        if (trafficChart.options.scales && trafficChart.options.scales.y) {
            trafficChart.options.scales.y.suggestedMax = dynamicTrfMax;
            trafficChart.options.scales.y.max = dynamicTrfMax;
        }
        trafficChart.update('none');
    }
}

// Poll /api/status for live dashboard metrics, WAN status, and alerts.
async function pollRealtimeStatus(options = {}) {
    const { fromInterval = false, abortPrevious = false } = options;

    if (fromInterval && isStatusPollInFlight) {
        return;
    }

    if (abortPrevious && statusPollController) {
        statusPollController.abort();
        statusPollController = null;
    }

    const controller = new AbortController();
    statusPollController = controller;
    isStatusPollInFlight = true;

    const indicator = document.querySelector('.status-indicator');
    const statusText = indicator ? indicator.querySelector('.status-text') : null;

    try {
        const response = await fetch(`/api/status?range=${encodeURIComponent(currentDashboardRange)}`, {
            cache: 'no-store',
            signal: controller.signal
        });
        if (!response.ok) {
            handleServerDisconnected(indicator, statusText);
            return;
        }

        const data = await response.json();
        handleServerConnected(indicator, statusText);
        updateDashboardView(data);
        saveDashboardDataToStorage(data);
        setTimeout(prefetchHistoricalRanges, 1500);
    } catch (error) {
        if (error && error.name === 'AbortError') {
            return;
        }
        handleServerDisconnected(indicator, statusText);
    } finally {
        if (statusPollController === controller) {
            statusPollController = null;
            isStatusPollInFlight = false;
        }
    }
}

// Update connection status indicator to live polling state.
function handleServerConnected(indicator, statusText) {
    if (indicator) {
        indicator.classList.remove('is-offline');
        indicator.removeAttribute('title');
    }
    if (statusText) {
        statusText.textContent = 'LIVE POLLING';
    }
}

// Update connection status indicator to stopped state and load cached data.
function handleServerDisconnected(indicator, statusText) {
    if (indicator) {
        indicator.classList.add('is-offline');
        indicator.removeAttribute('title');
    }
    if (statusText) {
        statusText.textContent = 'POLLING STOPPED';
    }

    const cachedData = loadDashboardDataFromStorage();
    const cachedChart = loadChartHistoryFromStorage(currentDashboardRange);

    if (cachedChart && cachedChart.labels && cachedChart.labels.length > 0) {
        applyChartHistory(cachedChart);
    }

    if (cachedData) {
        updateDashboardView(cachedData);
    }
}

// Append a new data point to a Chart.js instance within max point limit.
function pushChartData(chart, label, values) {
    if (!chart) return;
    chart.data.labels.push(label);
    values.forEach((val, idx) => {
        if (chart.data.datasets[idx]) {
            chart.data.datasets[idx].data.push(val);
        }
    });

    if (chart.data.labels.length > MAX_CHART_POINTS) {
        chart.data.labels.shift();
        chart.data.datasets.forEach(ds => ds.data.shift());
    }

    if (chart.options.scales && chart.options.scales.y && chart === cpuMemChart) {
        const allVals = chart.data.datasets.flatMap(ds => ds.data);
        const maxV = allVals.length > 0 ? Math.max(...allVals) : 0;
        const dynamicMax = maxV > 100 ? Math.ceil((maxV * 1.2) / 10) * 10 : 100;
        chart.options.scales.y.max = dynamicMax;
        chart.options.scales.y.suggestedMax = dynamicMax;
    }

    chart.update('none');
}

// Update KPIs, WAN card, charts, device table, and alerts stream from API data.
function updateDashboardView(data) {
    if (data.summary) {
        const kpiTot = document.getElementById('kpiTotal');
        const kpiOn = document.getElementById('kpiOnline');
        const kpiOff = document.getElementById('kpiOffline');
        const kpiAlt = document.getElementById('kpiAlerts');

        if (kpiTot) kpiTot.textContent = data.summary.total_devices;
        if (kpiOn) kpiOn.textContent = data.summary.devices_online;
        if (kpiOff) kpiOff.textContent = data.summary.devices_offline;
        if (kpiAlt) kpiAlt.textContent = data.summary.active_alerts;

        const filterAll = document.querySelector('.badge-filter[data-filter="all"]');
        const filterUp = document.querySelector('.badge-filter[data-filter="UP"]');
        const filterDown = document.querySelector('.badge-filter[data-filter="DOWN"]');
        if (filterAll) filterAll.textContent = `All (${data.summary.total_devices})`;
        if (filterUp) filterUp.textContent = `Online (${data.summary.devices_online})`;
        if (filterDown) filterDown.textContent = `Offline (${data.summary.devices_offline})`;
    }

    if (data.wan) {
        updateWanCard(data.wan);
    }

    if (data.metrics) {
        if (data.history) {
            applyChartHistory(data.history);
        }
        isRangeJustChanged = false;
    }

    if (data.devices && data.devices.length > 0) {
        renderDeviceTable(data.devices);
    }

    if (data.alerts !== undefined) {
        renderAlertsStream(data.alerts);
    }
}

// Update the Biznet WAN banner card with latest throughput and ping metrics.
function updateWanCard(wan) {
    if (!wan) return;
    const dlEl = document.getElementById('wanDownloadVal');
    const ulEl = document.getElementById('wanUploadVal');
    const dlProg = document.getElementById('wanDlProgress');
    const ulProg = document.getElementById('wanUlProgress');
    const dlPctEl = document.getElementById('wanDlUtilPct');
    const ulPctEl = document.getElementById('wanUlUtilPct');
    const dlCapEl = document.getElementById('wanDlCapVal');
    const latEl = document.getElementById('wanLatencyVal');
    const lossEl = document.getElementById('wanLossVal');
    const gwLatEl = document.getElementById('wanGwLatencyVal');
    const errEl = document.getElementById('wanErrorsVal');
    const qPill = document.getElementById('wanQualityPill');
    const statusText = document.getElementById('wanStatusText');
    const statusDot = document.getElementById('wanStatusDot');
    const linkBadge = document.getElementById('wanLinkBadge');
    const lastSync = document.getElementById('wanLastSync');

    const dlVal = wan.download_mbps !== undefined ? wan.download_mbps : 0.0;
    const ulVal = wan.upload_mbps !== undefined ? wan.upload_mbps : 0.0;
    const totVal = wan.total_mbps !== undefined ? wan.total_mbps : (Math.round((dlVal + ulVal) * 10) / 10);
    const cap = wan.capacity_mbps || 100;
    const utilPct = wan.utilization_pct !== undefined ? wan.utilization_pct : (cap > 0 ? Math.round((totVal / cap) * 1000) / 10 : 0);
    const dlUtilPct = cap > 0 ? Math.round((dlVal / cap) * 1000) / 10 : 0;
    const ulUtilPct = cap > 0 ? Math.round((ulVal / cap) * 1000) / 10 : 0;

    if (dlEl) dlEl.textContent = dlVal;
    if (ulEl) ulEl.textContent = ulVal;
    if (dlProg) dlProg.style.width = `${Math.min(100, Math.max(0, dlUtilPct))}%`;
    if (ulProg) ulProg.style.width = `${Math.min(100, Math.max(0, ulUtilPct))}%`;

    const utilCombinedVal = document.getElementById('wanUtilCombinedVal');
    const capValCombined = document.getElementById('wanCapValCombined');
    if (utilCombinedVal) utilCombinedVal.textContent = `${utilPct}%`;
    if (capValCombined) capValCombined.textContent = cap;

    if (latEl && wan.latency_ms !== undefined) latEl.textContent = wan.latency_ms;
    if (lossEl && wan.packet_loss !== undefined) lossEl.textContent = wan.packet_loss;
    if (gwLatEl && wan.gateway_latency_ms !== undefined) gwLatEl.textContent = wan.gateway_latency_ms;
    if (errEl) {
        const rxErr = wan.rx_errors !== undefined ? wan.rx_errors : 0;
        const txErr = wan.tx_errors !== undefined ? wan.tx_errors : 0;
        errEl.textContent = `${rxErr} / ${txErr}`;
        errEl.style.color = '';
    }
    if (lastSync && wan.last_updated) lastSync.textContent = wan.last_updated;

    if (qPill) {
        const qLabel = wan.quality_label || (wan.quality_color === 'red' ? 'Abnormal Connection' : 'Normal Connection');
        const qColor = wan.quality_color || (wan.status === 'DOWN' ? 'red' : 'green');
        qPill.textContent = qLabel;
        qPill.className = `wan-q-pill pill-${qColor}`;
    }

    const isUp = wan.status === 'UP';
    if (statusText) {
        statusText.textContent = wan.status || 'UP';
    }
    if (statusDot) {
        statusDot.className = `live-dot dot-${isUp ? 'green' : 'red'}`;
    }
    if (linkBadge) {
        linkBadge.className = `wan-badge-status status-${isUp ? 'up' : 'down'}`;
    }
}

let currentWanLogs = [];
let currentWanLogFilter = 'all';

// Bind event listeners for WAN speedtest and 24-hour log modals.
function setupWanActions() {
    const btnSpeedtest = document.getElementById('btnWanSpeedtest');
    const btnSeeLog = document.getElementById('btnWanSeeLog');
    const modalLog = document.getElementById('wanLogModal');
    const btnCloseLog = document.getElementById('btnWanLogClose');
    const btnCloseLogFooter = document.getElementById('btnWanLogCloseFooter');
    const btnRefreshLog = document.getElementById('btnWanLogRefresh');
    const btnExportLog = document.getElementById('btnWanLogExport');

    const modalSt = document.getElementById('wanSpeedtestModal');
    const btnCloseSt = document.getElementById('btnWanSpeedtestClose');
    const btnCloseStFooter = document.getElementById('btnWanSpeedtestCloseFooter');
    const btnRetestSt = document.getElementById('btnStModalRetest');

    if (btnSpeedtest) {
        btnSpeedtest.addEventListener('click', () => {
            handleWanSpeedtest();
        });
    }

    if (btnRetestSt) {
        btnRetestSt.addEventListener('click', () => {
            handleWanSpeedtest();
        });
    }

    if (btnCloseSt) btnCloseSt.addEventListener('click', closeWanSpeedtestModal);
    if (btnCloseStFooter) btnCloseStFooter.addEventListener('click', closeWanSpeedtestModal);

    if (modalSt) {
        modalSt.addEventListener('click', (e) => {
            if (e.target === modalSt) closeWanSpeedtestModal();
        });
    }

    if (btnSeeLog) {
        btnSeeLog.addEventListener('click', () => {
            openWanLogModal();
        });
    }

    if (btnCloseLog) btnCloseLog.addEventListener('click', closeWanLogModal);
    if (btnCloseLogFooter) btnCloseLogFooter.addEventListener('click', closeWanLogModal);

    if (modalLog) {
        modalLog.addEventListener('click', (e) => {
            if (e.target === modalLog) closeWanLogModal();
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (modalSt && modalSt.style.display !== 'none') closeWanSpeedtestModal();
            if (modalLog && modalLog.style.display !== 'none') closeWanLogModal();
            const modalAp = document.getElementById('apClientsModal');
            if (modalAp && modalAp.style.display !== 'none') closeApModal();
        }
    });

    if (btnRefreshLog) {
        btnRefreshLog.addEventListener('click', () => {
            fetchWanLogs();
        });
    }

    if (btnExportLog) {
        btnExportLog.addEventListener('click', exportWanLogsToCsv);
    }

    const filterBtns = document.querySelectorAll('.wan-filter-btn');
    filterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            filterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentWanLogFilter = btn.getAttribute('data-filter') || 'all';
            renderWanLogTableRows();
        });
    });
}

// Execute on-demand WAN speedtest and render results in the speedtest modal.
async function handleWanSpeedtest() {
    const modal = document.getElementById('wanSpeedtestModal');
    const loadingState = document.getElementById('speedtestLoadingState');
    const resultState = document.getElementById('speedtestResultState');
    const btnRetest = document.getElementById('btnStModalRetest');
    const btnTrigger = document.getElementById('btnWanSpeedtest');

    if (modal) {
        modal.style.display = 'flex';
        document.body.style.overflow = 'hidden';
    }
    if (loadingState) {
        loadingState.style.display = 'flex';
        loadingState.style.flexDirection = 'column';
        loadingState.style.alignItems = 'center';
        loadingState.style.justifyContent = 'center';
    }
    if (resultState) resultState.style.display = 'none';
    if (btnRetest) btnRetest.disabled = true;
    if (btnTrigger) btnTrigger.classList.add('loading');

    try {
        const res = await fetch('/api/wan/speedtest', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        const data = await res.json();
        if (res.ok && data.status === 'success') {
            const w = data.wan;
            const stDl = document.getElementById('stModalDlVal');
            const stUl = document.getElementById('stModalUlVal');
            const stDlUtil = document.getElementById('stModalDlUtil');
            const stUlUtil = document.getElementById('stModalUlUtil');
            const stDlProg = document.getElementById('stModalDlProgress');
            const stUlProg = document.getElementById('stModalUlProgress');
            const stLat = document.getElementById('stModalLat');
            const stGwLat = document.getElementById('stModalGwLat');
            const stLoss = document.getElementById('stModalLoss');
            const stQPill = document.getElementById('stModalQualityPill');
            const stTs = document.getElementById('stModalTimestamp');

            const dlVal = w.download_mbps !== undefined ? w.download_mbps : 0.0;
            const ulVal = w.upload_mbps !== undefined ? w.upload_mbps : 0.0;
            const totVal = w.total_mbps !== undefined ? w.total_mbps : (Math.round((dlVal + ulVal) * 10) / 10);
            const cap = w.capacity_mbps || 100;
            const utilPct = w.utilization_pct !== undefined ? w.utilization_pct : (cap > 0 ? Math.round((totVal / cap) * 1000) / 10 : 0);
            const dlPct = cap > 0 ? Math.round((dlVal / cap) * 1000) / 10 : 0;
            const ulPct = cap > 0 ? Math.round((ulVal / cap) * 1000) / 10 : 0;

            if (stDl) stDl.textContent = dlVal;
            if (stUl) stUl.textContent = ulVal;
            if (stDlUtil) stDlUtil.textContent = `${dlPct}% Utilization`;
            if (stUlUtil) stUlUtil.textContent = `${ulPct}% Utilization`;
            if (stDlProg) stDlProg.style.width = `${Math.min(100, Math.max(0, dlPct))}%`;
            if (stUlProg) stUlProg.style.width = `${Math.min(100, Math.max(0, ulPct))}%`;
            if (stLat) stLat.textContent = `${w.latency_ms} ms`;
            if (stGwLat) stGwLat.textContent = `${w.gateway_latency_ms} ms`;
            if (stLoss) stLoss.textContent = `${w.packet_loss}%`;
            if (stQPill) {
                const isDown = w.status === 'DOWN' || w.quality_color === 'red';
                stQPill.textContent = w.quality_label || (isDown ? 'Abnormal Connection' : 'Normal Connection');
                stQPill.className = 'st-m-val';
                stQPill.style.color = '#ffffff';
                stQPill.style.background = 'transparent';
                stQPill.style.border = 'none';
                stQPill.style.boxShadow = 'none';
            }
            if (stTs) {
                const rawTime = w.last_updated || new Date().toLocaleTimeString('id-ID');
                const cleanTime = rawTime.replace(/\s*\(.*?\)/g, '').trim();
                stTs.textContent = cleanTime;
            }

            if (loadingState) loadingState.style.display = 'none';
            if (resultState) resultState.style.display = 'block';
        } else {
            alert('Failed to execute speedtest: ' + (data.message || 'Error'));
            closeWanSpeedtestModal();
        }
    } catch (e) {
        console.error('Speedtest error:', e);
        alert('An error occurred while executing real-time speedtest.');
        closeWanSpeedtestModal();
    } finally {
        if (btnRetest) btnRetest.disabled = false;
        if (btnTrigger) btnTrigger.classList.remove('loading');
    }
}

// Close the WAN speedtest modal and restore page scrolling.
function closeWanSpeedtestModal() {
    const modal = document.getElementById('wanSpeedtestModal');
    if (!modal) return;
    modal.style.display = 'none';
    document.body.style.overflow = '';
}

// Open the 24-hour WAN polling log modal and fetch logs.
function openWanLogModal() {
    const modal = document.getElementById('wanLogModal');
    if (!modal) return;
    modal.style.display = 'flex';
    document.body.style.overflow = 'hidden';
    fetchWanLogs();
}

// Close the 24-hour WAN polling log modal and restore page scrolling.
function closeWanLogModal() {
    const modal = document.getElementById('wanLogModal');
    if (!modal) return;
    modal.style.display = 'none';
    document.body.style.overflow = '';
}

// Fetch 24-hour WAN polling logs from /api/wan/logs and render the table.
async function fetchWanLogs(silent = false) {
    const tbody = document.getElementById('wanLogTableBody');
    if (!silent && tbody) {
        tbody.innerHTML = `
            <tr>
                <td colspan="9" style="text-align: center; padding: 45px 20px;">
                    <div class="speedtest-gauge-wrap" style="display:flex; flex-direction:column; align-items:center; justify-content:center;">
                        <div class="speedtest-spinner"></div>
                        <div class="speedtest-testing-txt" style="margin-top:14px; font-size:14px; font-weight:600; color:#f8fafc;">Loading 24-Hour Polling Logs</div>
                        <div class="speedtest-step-sub" style="font-size:12px; color:#94a3b8; margin-top:4px;">Retrieving telemetry snapshots from database</div>
                    </div>
                </td>
            </tr>
        `;
    }

    try {
        const res = await fetch('/api/wan/logs', { cache: 'no-store' });
        if (res.ok) {
            const data = await res.json();
            currentWanLogs = data.logs || [];
            updateWanLogCounts();
            renderWanLogTableRows();
        } else if (tbody) {
            tbody.innerHTML = `<tr><td colspan="9" style="text-align: center; padding: 24px; color: #ef4444;">Failed to load logs (${res.status})</td></tr>`;
        }
    } catch (e) {
        console.error('Error fetching WAN logs:', e);
        if (tbody) {
            tbody.innerHTML = `<tr><td colspan="9" style="text-align: center; padding: 24px; color: #ef4444;">Network error occurred while loading logs.</td></tr>`;
        }
    }
}

// Update filter counts (All, UP, Issue) in the WAN log modal.
function updateWanLogCounts() {
    const countAllEl = document.getElementById('wanLogCountAll');
    const countUpEl = document.getElementById('wanLogCountUp');
    const countIssueEl = document.getElementById('wanLogCountIssue');

    const total = currentWanLogs.length;
    const upCount = currentWanLogs.filter(l => l.status === 'UP' && (l.latency_ms <= 45 && l.packet_loss <= 2.0 && (!l.total_errors || l.total_errors === 0))).length;
    const issueCount = total - upCount;

    if (countAllEl) countAllEl.textContent = total;
    if (countUpEl) countUpEl.textContent = upCount;
    if (countIssueEl) countIssueEl.textContent = issueCount;
}

// Render filtered WAN polling log rows inside the log modal table.
function renderWanLogTableRows() {
    const tbody = document.getElementById('wanLogTableBody');
    if (!tbody) return;

    let filtered = currentWanLogs;
    if (currentWanLogFilter === 'up') {
        filtered = currentWanLogs.filter(l => l.status === 'UP' && (l.latency_ms <= 45 && l.packet_loss <= 2.0 && (!l.total_errors || l.total_errors === 0)));
    } else if (currentWanLogFilter === 'issue') {
        filtered = currentWanLogs.filter(l => l.status === 'DOWN' || l.latency_ms > 45 || l.packet_loss > 2.0 || (l.total_errors && l.total_errors > 0));
    }

    if (filtered.length === 0) {
        tbody.innerHTML = `<tr><td colspan="9" style="text-align: center; padding: 28px; color: #94a3b8;">No log records found matching this filter.</td></tr>`;
        return;
    }

    const rowsHtml = filtered.map(item => {
        const isDown = item.status === 'DOWN';
        const statusClass = isDown ? 'down' : 'up';
        const statusLabel = isDown ? 'DOWN' : 'UP';

        return `
            <tr>
                <td style="color: #ffffff; font-weight: 500;">${escapeHtml(item.timestamp)}</td>
                <td>
                    <span class="wan-badge-status-sm ${statusClass}">
                        <span class="live-dot dot-${isDown ? 'red' : 'green'}" style="width: 5px; height: 5px;"></span>
                        ${statusLabel}
                    </span>
                </td>
                <td style="color: #ffffff; font-weight: 600;">${item.download_mbps} Mbps</td>
                <td style="color: #ffffff; font-weight: 600;">${item.upload_mbps} Mbps</td>
                <td style="color: #ffffff; font-weight: 600;">${item.total_mbps} Mbps</td>
                <td style="color: #ffffff; font-weight: 500;">${item.latency_ms} ms</td>
                <td style="color: #ffffff; font-weight: 500;">${item.gateway_latency_ms} ms</td>
                <td style="color: #ffffff; font-weight: 500;">${item.packet_loss}%</td>
                <td style="color: #ffffff; font-weight: 500;">${item.rx_errors || 0} / ${item.tx_errors || 0} pkts</td>
            </tr>
        `;
    }).join('');

    tbody.innerHTML = rowsHtml;
}

// Export loaded WAN polling logs as a downloadable CSV file.
function exportWanLogsToCsv() {
    if (!currentWanLogs || currentWanLogs.length === 0) {
        alert('No log data available to export.');
        return;
    }

    const headers = ['Timestamp', 'Interface', 'Provider', 'Status', 'Download_Mbps', 'Upload_Mbps', 'Total_Mbps', 'Latency_1.1.1.1_ms', 'Gateway_Latency_ms', 'Packet_Loss_pct', 'Rx_Errors', 'Tx_Errors', 'Total_Errors'];
    const csvRows = [headers.join(',')];

    currentWanLogs.forEach(r => {
        const rx = r.rx_errors || 0;
        const tx = r.tx_errors || 0;
        const tot = r.total_errors !== undefined ? r.total_errors : (rx + tx);
        csvRows.push([
            `"${r.timestamp}"`,
            `"${r.interface}"`,
            `"${r.provider}"`,
            `"${r.status}"`,
            r.download_mbps,
            r.upload_mbps,
            r.total_mbps,
            r.latency_ms,
            r.gateway_latency_ms,
            r.packet_loss,
            rx,
            tx,
            tot
        ].join(','));
    });

    const csvContent = 'data:text/csv;charset=utf-8,' + encodeURIComponent(csvRows.join('\n'));
    const link = document.createElement('a');
    link.setAttribute('href', csvContent);
    const dateStr = new Date().toISOString().slice(0, 10);
    link.setAttribute('download', `agiva_biznet_wan_logs_24h_${dateStr}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
}

// Render monitored devices table rows sorted with core devices first, then APs.
function renderDeviceTable(devices) {
    const tbody = document.getElementById('deviceTableBody');
    if (!tbody) return;

    devices.sort((a, b) => {
        const aIsAp = Boolean(a.is_ap);
        const bIsAp = Boolean(b.is_ap);
        if (aIsAp !== bIsAp) return aIsAp ? 1 : -1;
        if (!aIsAp && !bIsAp) return Number(a.id) - Number(b.id);
        return String(a.name || '').localeCompare(String(b.name || ''));
    });

    let html = '';
    devices.forEach(dev => {
        const isAp = Boolean(dev.is_ap);
        const vendorClass = (dev.vendor || '').toLowerCase().replace(/\s+/g, '-');
        const isUp = dev.status === 'UP';
        const statusBadge = isUp
            ? `<span class="status-badge badge-up"><span class="badge-dot-green"></span> UP</span>`
            : `<span class="status-badge badge-down"><span class="badge-dot-red"></span> DOWN</span>`;

        const hasMetrics = isUp && dev.cpu !== null && dev.cpu !== undefined && dev.mem !== null && dev.mem !== undefined;
        const metricContent = hasMetrics
            ? `<div class="metric-bars">
                <div class="mini-bar-row">
                    <span class="mini-lbl">C:</span>
                    <div class="progress-bar-bg">
                        <div class="progress-bar-fill fill-cpu" style="width: ${dev.cpu}%"></div>
                    </div>
                    <span class="mini-val">${dev.cpu}%</span>
                </div>
                <div class="mini-bar-row">
                    <span class="mini-lbl">M:</span>
                    <div class="progress-bar-bg">
                        <div class="progress-bar-fill fill-mem" style="width: ${dev.mem}%"></div>
                    </div>
                    <span class="mini-val">${dev.mem}%</span>
                </div>
               </div>`
            : `<span class="text-muted">-</span>`;

        const nameSubHtml = isAp
            ? `<span class="device-sub-meta">AP &bull; ${escapeHtml(dev.connected_switch || '-')} (${escapeHtml(dev.connected_port || 'PoE Port')})</span>`
            : '';

        const actionHtml = isAp
            ? `<button type="button" class="btn-action btn-detail btn-ap-clients"
                    data-ap-name="${escapeHtml(dev.ap_name || dev.name)}"
                    data-ap-port="${escapeHtml(dev.connected_port || 'PoE Port')}"
                    data-ap-speed="${escapeHtml(dev.speed || '1 Gbps')}"
                    onclick="openApModal(this.dataset.apName, this.dataset.apPort, this.dataset.apSpeed)">
                    Details
               </button>`
            : `<a href="/device/${dev.id}" class="btn-action btn-detail">Details</a>`;

        html += `
        <tr class="device-row filter-${dev.status}" id="row-dev-${escapeHtml(String(dev.id))}"
            data-id="${escapeHtml(String(dev.id))}"
            data-name="${escapeHtml(dev.name)}"
            data-ip="${escapeHtml(dev.ip)}"
            data-vendor="${escapeHtml(dev.vendor)}"
            data-site="${escapeHtml(dev.site)}"
            data-status="${escapeHtml(dev.status)}"
            data-is-ap="${isAp ? 'true' : 'false'}">
            <td class="col-name">
                <strong>${escapeHtml(dev.name)}</strong>
                ${nameSubHtml}
            </td>
            <td class="col-ip"><code>${escapeHtml(dev.ip)}</code></td>
            <td class="col-vendor"><span class="vendor-badge badge-${vendorClass}">${escapeHtml(dev.vendor)}</span></td>
            <td class="col-site">${escapeHtml(dev.site)}</td>
            <td class="col-status">${statusBadge}</td>
            <td class="col-metrics">${metricContent}</td>
            <td class="col-uptime">${escapeHtml(dev.uptime || 'Unknown')}</td>
            <td class="col-action text-center">${actionHtml}</td>
        </tr>`;
    });
    tbody.innerHTML = html;
    applyTableFilters();
    if (typeof window.__syncAlertsSidebarHeight === 'function') {
        window.__syncAlertsSidebarHeight();
    }
}

// Render active alerts sidebar cards or empty operational state.
function renderAlertsStream(alerts) {
    const stream = document.getElementById('alertsStream');
    if (!stream) return;

    if (!alerts || alerts.length === 0) {
        stream.innerHTML = `
            <div style="text-align: center; padding: 40px 10px; color: #64748b;">
                <svg style="width: 40px; height: 40px; stroke: #10b981; fill: none; margin: 0 auto 8px auto; display: block;"
                    viewBox="0 0 24 24">
                    <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke-width="2" stroke-linecap="round"
                        stroke-linejoin="round" />
                    <polyline points="22 4 12 14.01 9 11.01" stroke-width="2" stroke-linecap="round"
                        stroke-linejoin="round" />
                </svg>
                <p style="font-size: 0.9rem; font-weight: 500; color: #94a3b8; margin: 0 0 4px 0;">All Systems Operational</p>
                <span style="font-size: 0.75rem; color: #64748b;">No active alerts requiring mitigation</span>
            </div>
        `;
        return;
    }

    let html = '';
    alerts.forEach(alert => {
        const sevLower = (alert.severity || 'warning').toLowerCase();
        const badgeClass = alert.severity === 'CRITICAL' ? 'badge-crit' : 'badge-warn';
        const isAck = alert.acknowledged;

        html += `
        <div class="alert-card card-severity-${sevLower} ${isAck ? 'is-ack' : ''}" id="alert-card-${alert.id}">
            <div class="alert-card-header">
                <div class="alert-title-wrap">
                    <span class="alert-severity-badge ${badgeClass}">${escapeHtml(alert.severity)}</span>
                    <span class="alert-time">${escapeHtml(alert.triggered_at)}</span>
                </div>
                <span class="alert-id">#${alert.id}</span>
            </div>
            <div class="alert-device-name">
                <strong>${escapeHtml(alert.device_name || 'Device')}</strong> (${escapeHtml(alert.ip || '-')})
            </div>
            <p class="alert-message">${escapeHtml(alert.message)}</p>
            <div class="alert-footer">
                ${isAck ? `
                    <span class="badge-ack-state text-warning">
                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.5" style="display:inline-block; vertical-align:middle; margin-right:3px;">
                            <polyline points="20 6 9 17 4 12"></polyline>
                        </svg>Acknowledged</span>
                    <span class="text-muted-xs">${escapeHtml(alert.acknowledged_by || 'Confirmed')}</span>
                ` : `
                    <span class="badge-ack-state text-warning">Pending ACK</span>
                `}
            </div>
        </div>`;
    });
    stream.innerHTML = html;
}

// Extract current monitored device metadata from DOM table rows.
function getDevicesList() {
    const rows = document.querySelectorAll('#deviceTableBody .device-row');
    const list = [];
    rows.forEach(r => {
        list.push({
            id: r.getAttribute('data-id') || (r.id ? r.id.replace('row-dev-', '') : ''),
            name: r.getAttribute('data-name') || r.querySelector('.device-name-wrap strong')?.textContent.trim() || '',
            ip: r.getAttribute('data-ip') || r.querySelector('.col-ip code')?.textContent.trim() || '',
            vendor: r.getAttribute('data-vendor') || r.querySelector('.vendor-badge')?.textContent.trim() || '',
            site: r.getAttribute('data-site') || r.querySelector('.col-site')?.textContent.trim() || '',
            status: r.getAttribute('data-status') || (r.classList.contains('filter-UP') ? 'UP' : 'DOWN')
        });
    });
    return list;
}

// Filter devices by vendor or site and render search dropdown results.
function updateSearchDropdown(query) {
    const dropdown = document.getElementById('searchResultsDropdown');
    const clearBtn = document.getElementById('clearSearchBtn');
    if (!dropdown) return;

    if (clearBtn) {
        clearBtn.style.display = query ? 'flex' : 'none';
    }

    if (!query) {
        dropdown.style.display = 'none';
        dropdown.innerHTML = '';
        return;
    }

    const devices = getDevicesList();
    const matches = devices.filter(d =>
        (d.vendor && d.vendor.toLowerCase().includes(query)) ||
        (d.site && d.site.toLowerCase().includes(query))
    );

    if (matches.length > 0) {
        let itemsHtml = '';
        matches.forEach(dev => {
            const vendorClass = (dev.vendor || '').toLowerCase().replace(/\s+/g, '-');
            const vendorInitial = (dev.vendor || 'D')[0].toUpperCase();

            itemsHtml += `
            <li class="search-dropdown-item" onclick="window.location.href='/device/${dev.id}'">
                <div class="search-item-info">
                    <div>
                        <div class="search-item-name">${escapeHtml(dev.name)}</div>
                        <div class="search-item-meta">
                            <span class="vendor-badge badge-${vendorClass}" style="padding: 1px 6px; font-size: 10px;">${escapeHtml(dev.vendor)}</span>
                            <span>•</span>
                            <span style="color: #cbd5e1; font-weight: 500;">Site: ${escapeHtml(dev.site)}</span>
                            <span>•</span>
                            <span class="search-item-ip">${escapeHtml(dev.ip)}</span>
                        </div>
                    </div>
                </div>
            </li>`;
        });

        dropdown.innerHTML = `
            <div class="search-dropdown-header">
                <span>${matches.length} Devices Found</span>
            </div>
            <ul class="search-dropdown-list">
                ${itemsHtml}
            </ul>
        `;
        dropdown.style.display = 'block';
    } else {
        dropdown.innerHTML = `
            <div class="search-dropdown-header">
                <span>0 Devices Found</span>
            </div>
            <div class="search-dropdown-empty">
                No devices found matching vendor or site "<strong>${escapeHtml(query)}</strong>".
            </div>
        `;
        dropdown.style.display = 'block';
    }
}

// Smoothly scroll to the monitored devices table section.
function scrollToDevicesTable() {
    const dropdown = document.getElementById('searchResultsDropdown');
    if (dropdown) dropdown.style.display = 'none';
    const tableSection = document.getElementById('monitored-devices');
    if (tableSection) {
        tableSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
}

let currentDeviceSearch = '';

// Filter monitored device rows by status tab and search query.
function applyTableFilters() {
    const activeFilterBtn = document.querySelector('.badge-filter.active');
    const statusFilter = activeFilterBtn ? activeFilterBtn.getAttribute('data-filter') : 'all';
    const q = currentDeviceSearch.trim().toLowerCase();

    const rows = document.querySelectorAll('#deviceTableBody .device-row');
    let visibleCount = 0;

    rows.forEach(row => {
        const rowStatus = row.getAttribute('data-status') || (row.classList.contains('filter-UP') ? 'UP' : 'DOWN');
        const matchesStatus = statusFilter === 'all' || rowStatus === statusFilter;

        let matchesSearch = true;
        if (q) {
            const devId = row.getAttribute('data-id') || (row.id ? row.id.replace('row-dev-', '') : '');
            const devName = (row.getAttribute('data-name') || '').toLowerCase();
            const devIp = (row.getAttribute('data-ip') || '').toLowerCase();
            const devVendor = (row.getAttribute('data-vendor') || '').toLowerCase();
            const devSite = (row.getAttribute('data-site') || '').toLowerCase();
            const devStatus = rowStatus.toLowerCase();

            matchesSearch = devId.includes(q) || ('dev-' + devId).includes(q) || ('#' + devId).includes(q) ||
                devName.includes(q) || devIp.includes(q) ||
                devVendor.includes(q) || devSite.includes(q) ||
                devStatus.includes(q);
        }

        if (matchesStatus && matchesSearch) {
            row.style.display = '';
            visibleCount++;
        } else {
            row.style.display = 'none';
        }
    });

    const tbody = document.getElementById('deviceTableBody');
    let emptyRow = document.getElementById('noResultsRow');
    if (visibleCount === 0 && rows.length > 0) {
        let emptyMessage = '';
        if (q) {
            emptyMessage = `No devices found matching "${escapeHtml(currentDeviceSearch)}"`;
        } else {
            emptyMessage = statusFilter === 'DOWN' ? 'No devices currently offline.' :
                statusFilter === 'UP' ? 'No devices currently online.' :
                    'No devices available.';
        }

        if (!emptyRow && tbody) {
            emptyRow = document.createElement('tr');
            emptyRow.id = 'noResultsRow';
            tbody.appendChild(emptyRow);
        }
        if (emptyRow) {
            emptyRow.innerHTML = `<td colspan="8" class="text-center text-muted" style="padding: 28px; font-size: 13px;">${emptyMessage}</td>`;
        }
    } else if (emptyRow) {
        emptyRow.remove();
    }
}

// Escape HTML special characters to prevent XSS.
function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>'"]/g,
        tag => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[tag] || tag)
    );
}

// Bind click handlers for device table status filter badges.
function setupTableFilters() {
    const filterButtons = document.querySelectorAll('#monitored-devices .badge-filter');
    filterButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            filterButtons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            applyTableFilters();
        });
    });

    if (window.location.hash === '#monitored-devices') {
        scrollToDevicesTable();
    }
}

let currentClientTab = 'all';
let topClientsData = window.INITIAL_TOP_CLIENTS || null;

// Switch Top 10 wireless client tab by site (all, ho, corner).
function switchClientTab(site) {
    currentClientTab = site;
    const tabBtns = document.querySelectorAll('.client-tab-btn');
    tabBtns.forEach(btn => {
        if (btn.getAttribute('data-site') === site) {
            btn.classList.add('active');
        } else {
            btn.classList.remove('active');
        }
    });

    if (topClientsData && topClientsData[site]) {
        renderTopClientsTable(topClientsData[site]);
    } else {
        fetchTopClients(false);
    }
}

// Render Top 10 wireless client rows in the dashboard table.
function renderTopClientsTable(clients) {
    const tbody = document.getElementById('topClientsTableBody');
    if (!tbody) return;

    if (!clients || clients.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="8" style="text-align: center; padding: 30px; color: #94a3b8;">
                    No active clients found for this site.
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = clients.map(c => {
        let rankClass = 'rank-default';
        if (c.rank === 1) rankClass = 'rank-1';
        else if (c.rank === 2) rankClass = 'rank-2';
        else if (c.rank === 3) rankClass = 'rank-3';

        const siteTag = c.site_code === 'ho' ? 'badge-aruba' : 'badge-huawei';
        const hostnameSafe = escapeHtml(c.hostname || 'Station');
        const osSafe = escapeHtml(c.os || 'Wireless Device');
        const topAppSafe = escapeHtml(c.top_app || 'Idle');
        const isActive = (c.status || 'Active').toLowerCase() === 'active';
        const statusBadge = isActive 
            ? '<span class="status-badge badge-up"><span class="badge-dot-green"></span> Active</span>'
            : '<span class="status-badge badge-down"><span class="badge-dot-red"></span> Inactive</span>';

        return `
            <tr class="top-client-row site-${c.site_code || 'all'}" data-rank="${c.rank}">
                <td style="text-align: center;">
                    <span class="rank-pill ${rankClass}">#${c.rank}</span>
                </td>
                <td>
                    <div>
                        <strong>${hostnameSafe}</strong>
                        <span style="font-size: 11px; color: var(--text-muted); display: block;">${osSafe}</span>
                    </div>
                </td>
                <td>
                    <code>${c.ip || '-'}</code>
                    <span style="font-size: 11px; color: var(--text-muted); display: block;">${c.mac || '-'}</span>
                </td>
                <td>
                    <div style="display: flex; align-items: center; gap: 6px;">
                        <span class="site-tag ${siteTag}">${c.site || 'Site'}</span>
                        <span style="font-weight: 600; color: var(--text-primary); font-size: 13px;">${c.ap_name || '-'}</span>
                    </div>
                    <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">${c.switch || '-'} &bull; ${c.port || '-'}</div>
                </td>
                <td>
                    <div style="font-size: 13px; font-weight: 500; color: var(--text-primary); font-family: var(--font-sans);">
                        ${c.throughput_rx || '0 Kbps'}/${c.throughput_tx || '0 Kbps'}
                    </div>
                </td>
                <td>
                    <span style="font-size: 13px; font-weight: 500; color: var(--text-primary); font-family: var(--font-sans);">${c.cumulative_usage || '< 1 MB'}</span>
                </td>
                <td>
                    <span style="font-size: 13px; color: var(--text-secondary); font-family: var(--font-sans);">${topAppSafe}</span>
                </td>
                <td style="text-align: center;">
                    ${statusBadge}
                </td>
            </tr>
        `;
    }).join('');
}

// Fetch Top 10 wireless client telemetry from /api/clients/top10.
async function fetchTopClients(silent = false) {
    if (silent && isTopClientsInFlight) {
        return;
    }

    if (!silent && topClientsController) {
        topClientsController.abort();
        topClientsController = null;
    }

    const controller = new AbortController();
    topClientsController = controller;
    isTopClientsInFlight = true;

    try {
        const res = await fetch('/api/clients/top10', {
            cache: 'no-store',
            signal: controller.signal
        });
        const json = await res.json();
        if (json.success && json.data) {
            topClientsData = json.data;

            if (topClientsData[currentClientTab]) {
                renderTopClientsTable(topClientsData[currentClientTab]);
            }
        }
    } catch (e) {
        if (e && e.name === 'AbortError') {
            return;
        }
        if (!silent) console.error('Failed to fetch top clients:', e);
    } finally {
        if (topClientsController === controller) {
            topClientsController = null;
            isTopClientsInFlight = false;
        }
    }
}

window.switchClientTab = switchClientTab;
window.refreshTopClients = () => fetchTopClients(false);

// No-op placeholder for toast notifications.
function showToast(message, type = 'success') {
}

let currentApClientsCache = [];
let currentApDataObj = null;
let currentApSummaryObj = null;

// Open the wireless AP client telemetry modal from Monitored Devices and load client data.
async function openApModal(apName, portName, speed) {
    const modal = document.getElementById('apClientsModal');
    if (!modal) return;

    modal.style.display = 'flex';
    document.body.style.overflow = 'hidden';

    const titleEl = document.getElementById('modalApTitle');
    const subEl = document.getElementById('modalApSubtitle');
    if (titleEl) titleEl.textContent = apName;
    if (subEl) subEl.textContent = `Associated with ${portName || 'Port'} (${speed || '1 Gbps'})`;

    const tbody = document.getElementById('apClientsTableBody');
    if (tbody) {
        tbody.innerHTML = `
            <tr>
                <td colspan="6" style="text-align:center; padding:45px 20px;">
                    <div class="speedtest-gauge-wrap" style="display:flex; flex-direction:column; align-items:center; justify-content:center;">
                        <div class="speedtest-spinner"></div>
                        <div class="speedtest-testing-txt" style="margin-top:14px; font-size:14px; font-weight:600; color:#f8fafc;">Loading AP Wireless Telemetry</div>
                        <div class="speedtest-step-sub" style="font-size:12px; color:#94a3b8; margin-top:4px;">Connecting to Palo Alto PA-220 &amp; Switch FDB Table</div>
                    </div>
                </td>
            </tr>
        `;
    }

    await loadApData(apName);
}

// Close the wireless AP client telemetry modal.
function closeApModal() {
    const modal = document.getElementById('apClientsModal');
    if (modal) modal.style.display = 'none';
    document.body.style.overflow = '';
}

// Fetch wireless AP client telemetry from /api/ap/<ap_name>/clients.
async function loadApData(apName, force = false) {
    try {
        const url = `/api/ap/${encodeURIComponent(apName)}/clients` + (force ? `?force=1&_t=${Date.now()}` : '');
        const resp = await fetch(url);
        const json = await resp.json();
        if (!json.success || !json.data) {
            throw new Error(json.error || 'Failed to fetch AP data');
        }
        const data = json.data;
        const ap = data.ap;
        const summary = data.summary;
        currentApDataObj = ap;
        currentApSummaryObj = summary;
        currentApClientsCache = ap.clients || data.clients || [];

        const titleEl = document.getElementById('modalApTitle');
        const subEl = document.getElementById('modalApSubtitle');
        if (titleEl) titleEl.textContent = ap.name;
        if (subEl) subEl.textContent = `${ap.vendor} • ${ap.model}`;

        const badge = document.getElementById('modalApVendorBadge');
        if (badge) {
            if (summary.is_reachable) {
                badge.className = 'ap-live-badge';
                badge.style.background = 'rgba(16, 185, 129, 0.15)';
                badge.style.borderColor = 'rgba(16, 185, 129, 0.3)';
                badge.style.color = '#34d399';
                badge.innerHTML = `<span class="ap-live-dot" style="background:#10b981; box-shadow:0 0 8px #10b981;"></span>Online`;
            } else {
                badge.className = 'ap-live-badge';
                badge.style.background = 'rgba(239, 68, 68, 0.15)';
                badge.style.borderColor = 'rgba(239, 68, 68, 0.3)';
                badge.style.color = '#f87171';
                badge.innerHTML = `<span class="ap-live-dot" style="background:#ef4444; box-shadow:0 0 8px #ef4444;"></span>Offline`;
            }
        }

        const lastEl = document.getElementById('apLastUpdatedText');
        if (lastEl) lastEl.textContent = `Last Polled: ${summary.timestamp}`;

        renderApClientRows(currentApClientsCache);
    } catch (err) {
        console.error('AP client telemetry error:', err);
        const badge = document.getElementById('modalApVendorBadge');
        if (badge) {
            badge.className = 'ap-live-badge';
            badge.style.background = 'rgba(239, 68, 68, 0.15)';
            badge.style.borderColor = 'rgba(239, 68, 68, 0.3)';
            badge.style.color = '#f87171';
            badge.innerHTML = `<span class="ap-live-dot" style="background:#ef4444; box-shadow:0 0 8px #ef4444;"></span>Offline`;
        }
        const tbody = document.getElementById('apClientsTableBody');
        if (tbody) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" style="text-align:center; padding:30px; color:#94a3b8;">
                        Unable to load AP telemetry data: ${escapeHtml(err.message)}
                    </td>
                </tr>
            `;
        }
    }
}

// Render wireless client rows inside the AP modal table.
function renderApClientRows(clients) {
    const tbody = document.getElementById('apClientsTableBody');
    if (!tbody) return;

    if (!clients || !clients.length) {
        if (currentApSummaryObj && !currentApSummaryObj.is_reachable) {
            const ap = currentApDataObj;
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" style="text-align:center; padding:35px 20px; background:rgba(255, 255, 255, 0.015); border-radius:8px;">
                        <div style="display:flex; flex-direction:column; align-items:center; gap:8px;">
                            <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.8" style="color:#94a3b8;">
                                <path d="M5 12.55a11 11 0 0 1 14.08 0"></path>
                                <path d="M1.42 9a16 16 0 0 1 21.16 0"></path>
                                <path d="M8.53 16.11a6 6 0 0 1 6.95 0"></path>
                                <line x1="12" y1="20" x2="12.01" y2="20"></line>
                            </svg>
                            <div style="font-size:13px; font-weight:600; color:#e2e8f0;">No Clients Detected</div>
                            <div style="font-size:12px; color:#94a3b8; max-width:550px; line-height:1.5;">
                                There are currently no active client MAC addresses or devices associated with this Access Point port (IP: <strong>${escapeHtml(ap ? ap.ip_address : '')}</strong>).
                            </div>
                        </div>
                    </td>
                </tr>
            `;
        } else {
            const descr = (currentApDataObj && currentApDataObj.system_description) ? currentApDataObj.system_description : 'AP Online via Switch Port';
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" style="text-align:center; padding:35px 20px; color:#94a3b8;">
                        <div style="display:flex; flex-direction:column; align-items:center; gap:8px;">
                            <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2" style="color:#10b981;">
                                <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path>
                                <polyline points="22 4 12 14.01 9 11.01"></polyline>
                            </svg>
                            <div style="font-size:13px; font-weight:600; color:#f8fafc;">${escapeHtml(descr)} &bull; 0 Clients Detected</div>
                            <div style="font-size:12px; color:#64748b;">
                                No client devices are currently active in this switch port forwarding table.
                            </div>
                        </div>
                    </td>
                </tr>
            `;
        }
        return;
    }

    const ap = currentApDataObj || {};
    tbody.innerHTML = clients.map(c => {
        let osSvg = '';
        if (c.os_type === 'apple') {
            osSvg = '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" style="color:#10b981; flex-shrink:0;"><path d="M18.71 19.5c-.83 1.24-1.71 2.45-3.05 2.47-1.34.03-1.77-.79-3.29-.79-1.53 0-2 .77-3.27.82-1.31.05-2.3-1.32-3.14-2.53C4.25 17 2.94 12.45 4.7 9.39c.87-1.52 2.43-2.48 4.12-2.51 1.28-.02 2.5.87 3.29.87.78 0 2.26-1.07 3.81-.91.65.03 2.47.26 3.64 1.98-.09.06-2.17 1.28-2.15 3.81.03 3.02 2.65 4.03 2.68 4.04-.03.07-.42 1.44-1.38 2.83M15.97 6.37c.62-.75 1.04-1.8 0.93-2.85-.9.04-1.99.6-2.63 1.35-.57.65-1.07 1.72-.94 2.74 1 .08 2.02-.49 2.64-1.24z"/></svg>';
        } else if (c.os_type === 'windows') {
            osSvg = '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" style="color:#10b981; flex-shrink:0;"><path d="M3 5.55 10.36 4.5v6.95H3V5.55zm0 12.9 7.36 1.05v-6.95H3v5.9zm8.54 1.22L21 21v-8.45h-9.46v7.12zm0-15.34V11.45H21V3l-9.46 1.33z"/></svg>';
        } else if (c.os_type === 'linux') {
            osSvg = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" style="color:#10b981; flex-shrink:0;"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M9 9h6v6H9z"/></svg>';
        } else {
            osSvg = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" style="color:#10b981; flex-shrink:0;"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>';
        }

        const portDisplay = c.port || ap.connected_port || 'PoE Port';
        const switchDisplay = ap.connected_switch || 'Switch';
        const rxDisplay = c.throughput_rx || '0 Kbps';
        const txDisplay = c.throughput_tx || '0 Kbps';
        const rawSsid = (c.ssid || '').trim();
        const ssidHtml = (rawSsid && rawSsid !== '-')
            ? `<span style="display:inline-flex; align-items:center; gap:4px; padding:2px 8px; border-radius:6px; background:rgba(56,189,248,0.14); border:1px solid rgba(56,189,248,0.32); color:#7dd3fc; font-size:11px; font-weight:600;">${escapeHtml(rawSsid)}</span>`
            : `<span style="color:#64748b; font-size:12px;">-</span>`;

        return `
            <tr>
                <td>
                    <div class="client-host">
                        ${osSvg}
                        <div>
                            <div style="font-weight:600; color:#ffffff;">${escapeHtml(c.hostname)}</div>
                            <div style="font-size:11px; color:#ffffff;">${escapeHtml(c.os)}</div>
                        </div>
                    </div>
                </td>
                <td>
                    <div style="font-size:12px; color:#ffffff; font-weight:600;">${escapeHtml(c.ip || '-')}</div>
                    <div style="font-size:11px; color:#ffffff;">${escapeHtml(c.mac)}</div>
                </td>
                <td>${ssidHtml}</td>
                <td>
                    <div style="font-weight:600; color:#ffffff; font-size:12px;">${escapeHtml(portDisplay)}</div>
                    <div style="font-size:11px; color:#ffffff;">${escapeHtml(switchDisplay)}</div>
                </td>
                <td>
                    <div style="font-size:12px; font-weight:600; color:#ffffff;">
                        ${escapeHtml(rxDisplay)}/${escapeHtml(txDisplay)}
                    </div>
                </td>
                <td>
                    <div style="font-size:12px; font-weight:600; color:#ffffff;">
                        ${escapeHtml(c.cumulative_usage || '< 1 MB')}
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

// Keep Active & Recent Alerts sidebar height aligned dynamically with main column (charts + Monitored Devices).
function initAlertsSidebarSync() {
    const mainCol = document.querySelector('.content-layout > .main-column');
    const sidebar = document.querySelector('.content-layout > .alerts-sidebar');
    if (!mainCol || !sidebar) return;

    const syncHeight = () => {
        if (window.innerWidth <= 1024) {
            sidebar.style.height = '';
            sidebar.style.maxHeight = '';
            return;
        }
        const h = mainCol.offsetHeight;
        if (h > 0) {
            sidebar.style.height = `${h}px`;
            sidebar.style.maxHeight = `${h}px`;
        }
    };

    window.__syncAlertsSidebarHeight = syncHeight;
    syncHeight();
    if (typeof ResizeObserver !== 'undefined') {
        const ro = new ResizeObserver(syncHeight);
        ro.observe(mainCol);
    }
    window.addEventListener('resize', syncHeight);
}

window.openApModal = openApModal;
window.closeApModal = closeApModal;
