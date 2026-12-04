/**
 * CryptoSentinel – Chart.js Visualizations & Threat Gauges
 * Theme-aware: Automatically adapts colors to light/dark mode
 */

// Returns chart grid/label colors based on current theme
function getChartThemeColors() {
    const theme = document.documentElement.getAttribute('data-theme') || 'dark';
    if (theme === 'light') {
        return {
            grid: 'rgba(15, 23, 42, 0.08)',
            ticks: '#475569',
            radarGrid: 'rgba(15, 23, 42, 0.12)',
            pointLabels: '#334155',
            datasetBg: 'rgba(5, 150, 105, 0.15)',
            datasetBorder: '#059669',
            datasetPoint: '#0284C7',
        };
    }
    return {
        grid: 'rgba(51, 65, 85, 0.3)',
        ticks: '#64748B',
        radarGrid: 'rgba(51, 65, 85, 0.4)',
        pointLabels: '#94A3B8',
        datasetBg: 'rgba(37, 99, 235, 0.25)',
        datasetBorder: '#2563EB',
        datasetPoint: '#06B6D4',
    };
}

let dashboardChartInstances = {};

function initDashboardCharts(data) {
    // Destroy existing instances before re-render (for theme switch)
    Object.values(dashboardChartInstances).forEach(chart => {
        if (chart) chart.destroy();
    });
    dashboardChartInstances = {};

    const tc = getChartThemeColors();
    const theme = document.documentElement.getAttribute('data-theme') || 'dark';

    // 1. Trust Score Semi-Doughnut Gauge
    const trustCtx = document.getElementById('trustScoreChart');
    if (trustCtx) {
        const score = data.trustScore || 85;
        const remaining = 100 - score;
        let scoreColor = '#10B981';
        if (score < 40) scoreColor = '#EF4444';
        else if (score < 65) scoreColor = '#F59E0B';
        else if (score < 80) scoreColor = '#3B82F6';

        const emptyColor = theme === 'light' ? '#DDE2E8' : '#334155';

        dashboardChartInstances.trust = new Chart(trustCtx, {
            type: 'doughnut',
            data: {
                datasets: [{
                    data: [score, remaining],
                    backgroundColor: [scoreColor, emptyColor],
                    borderWidth: 0,
                    circumference: 240,
                    rotation: 240
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '80%',
                plugins: {
                    legend: { display: false },
                    tooltip: { enabled: false }
                }
            }
        });
    }

    // 2. Threat Detection Trend Line Chart
    const trendCtx = document.getElementById('threatTrendChart');
    if (trendCtx) {
        dashboardChartInstances.trend = new Chart(trendCtx, {
            type: 'line',
            data: {
                labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
                datasets: [
                    {
                        label: 'Phishing / Drainers',
                        data: [42, 55, 38, 70, 85, 62, 94],
                        borderColor: '#EF4444',
                        backgroundColor: 'rgba(239, 68, 68, 0.1)',
                        fill: true,
                        tension: 0.4,
                        pointRadius: 4,
                        pointHoverRadius: 6,
                    },
                    {
                        label: 'Honeypot Contracts',
                        data: [20, 28, 25, 35, 48, 40, 52],
                        borderColor: '#7C3AED',
                        backgroundColor: 'rgba(124, 58, 237, 0.1)',
                        fill: true,
                        tension: 0.4,
                        pointRadius: 4,
                        pointHoverRadius: 6,
                    },
                    {
                        label: 'Flash USDT Counterfeits',
                        data: [15, 12, 19, 24, 30, 22, 38],
                        borderColor: '#06B6D4',
                        backgroundColor: 'rgba(6, 182, 212, 0.1)',
                        fill: true,
                        tension: 0.4,
                        pointRadius: 4,
                        pointHoverRadius: 6,
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: {
                        labels: {
                            color: tc.ticks,
                            font: { family: 'Inter', size: 12 },
                            usePointStyle: true,
                            pointStyleWidth: 8,
                        }
                    },
                    tooltip: {
                        backgroundColor: theme === 'light' ? '#fff' : '#151D2E',
                        titleColor: theme === 'light' ? '#0F172A' : '#fff',
                        bodyColor: theme === 'light' ? '#334155' : '#94A3B8',
                        borderColor: theme === 'light' ? '#DDE2E8' : '#26334D',
                        borderWidth: 1,
                        padding: 12,
                        cornerRadius: 8,
                    }
                },
                scales: {
                    x: {
                        grid: { color: tc.grid },
                        ticks: { color: tc.ticks }
                    },
                    y: {
                        grid: { color: tc.grid },
                        ticks: { color: tc.ticks }
                    }
                }
            }
        });
    }

    // 3. Security Vector Threat Radar Chart
    const radarCtx = document.getElementById('threatRadarChart');
    if (radarCtx) {
        dashboardChartInstances.radar = new Chart(radarCtx, {
            type: 'radar',
            data: {
                labels: ['Wallet Drains', 'Contract Bugs', 'Flash Counterfeits', 'Typosquatting', 'AI Scam Chats', 'QR Code Scams'],
                datasets: [{
                    label: 'Platform Coverage',
                    data: [85, 78, 92, 65, 88, 70],
                    backgroundColor: tc.datasetBg,
                    borderColor: tc.datasetBorder,
                    pointBackgroundColor: tc.datasetPoint,
                    borderWidth: 2,
                    pointRadius: 4,
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    r: {
                        angleLines: { color: tc.radarGrid },
                        grid: { color: tc.radarGrid },
                        pointLabels: {
                            color: tc.pointLabels,
                            font: { family: 'Inter', size: 11 }
                        },
                        ticks: { display: false }
                    }
                }
            }
        });
    }
}

// Re-render charts on theme toggle
document.addEventListener('themeChanged', (e) => {
    const score = window._dashboardTrustScore || 85;
    if (Object.keys(dashboardChartInstances).length > 0) {
        initDashboardCharts({ trustScore: score });
    }
});
