// Dashboard Chart.js Visualizations
document.addEventListener('DOMContentLoaded', () => {
    // 1. Threat Distribution Doughnut Chart
    const threatChartCtx = document.getElementById('threatDoughnutChart');
    if (threatChartCtx) {
        new Chart(threatChartCtx, {
            type: 'doughnut',
            data: {
                labels: ['Safe / Verified', 'Low Risk', 'Medium Risk', 'High Risk', 'Critical Risk'],
                datasets: [{
                    data: [62, 18, 12, 5, 3],
                    backgroundColor: [
                        '#10B981',
                        '#06B6D4',
                        '#F59E0B',
                        '#F97316',
                        '#EF4444'
                    ],
                    borderWidth: 0,
                    hoverOffset: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: {
                            color: '#94A3B8',
                            font: { family: 'Inter', size: 12 },
                            usePointStyle: true,
                            padding: 15
                        }
                    }
                },
                cutout: '72%'
            }
        });
    }

    // 2. Security Scan Activity Velocity (Line Chart)
    const scanLineCtx = document.getElementById('scanActivityLineChart');
    if (scanLineCtx) {
        new Chart(scanLineCtx, {
            type: 'line',
            data: {
                labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
                datasets: [
                    {
                        label: 'Wallet Scans',
                        data: [120, 190, 300, 250, 420, 380, 510],
                        borderColor: '#2563EB',
                        backgroundColor: 'rgba(37, 99, 235, 0.1)',
                        fill: true,
                        tension: 0.4
                    },
                    {
                        label: 'Contract Audits',
                        data: [45, 80, 110, 95, 175, 140, 210],
                        borderColor: '#7C3AED',
                        backgroundColor: 'rgba(124, 58, 237, 0.1)',
                        fill: true,
                        tension: 0.4
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: {
                        grid: { color: 'rgba(51, 65, 85, 0.3)' },
                        ticks: { color: '#94A3B8' }
                    },
                    y: {
                        grid: { color: 'rgba(51, 65, 85, 0.3)' },
                        ticks: { color: '#94A3B8' }
                    }
                },
                plugins: {
                    legend: {
                        labels: { color: '#94A3B8', usePointStyle: true }
                    }
                }
            }
        });
    }
});
