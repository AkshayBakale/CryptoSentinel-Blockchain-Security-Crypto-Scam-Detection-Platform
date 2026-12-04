/**
 * CryptoSentinel – Main UI, Theme Toggle & Interactions
 */

// Theme Management (Light / Dark Mode)
function initTheme() {
    const savedTheme = localStorage.getItem('cryptosentinel_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', savedTheme);
    updateThemeIcon(savedTheme);
}

function toggleTheme() {
    const currentTheme = document.documentElement.getAttribute('data-theme') || 'dark';
    const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', newTheme);
    localStorage.setItem('cryptosentinel_theme', newTheme);
    updateThemeIcon(newTheme);
    // Notify charts and other components of theme change
    document.dispatchEvent(new CustomEvent('themeChanged', { detail: { theme: newTheme } }));
}

function updateThemeIcon(theme) {
    const icon = document.getElementById('theme-icon');
    const label = document.getElementById('theme-label');
    if (icon) {
        if (theme === 'light') {
            icon.className = 'fa-solid fa-moon text-primary';
            if (label) label.innerText = 'Dark';
        } else {
            icon.className = 'fa-solid fa-sun text-warning';
            if (label) label.innerText = 'Light';
        }
    }
}

document.addEventListener('DOMContentLoaded', () => {
    // 1. Initialize Theme
    initTheme();

    const themeToggleBtn = document.getElementById('theme-toggle-btn');
    if (themeToggleBtn) {
        themeToggleBtn.addEventListener('click', toggleTheme);
    }

    // 2. Mobile Sidebar Drawer Toggle
    const sidebarToggleBtn = document.getElementById('sidebar-toggle');
    const sidebar = document.querySelector('.sidebar');
    if (sidebarToggleBtn && sidebar) {
        sidebarToggleBtn.addEventListener('click', () => {
            sidebar.classList.toggle('active');
        });
    }

    // 3. Auto Dismiss Flash Alerts
    setTimeout(() => {
        const alerts = document.querySelectorAll('.alert-dismissible');
        alerts.forEach(alert => {
            const bsAlert = bootstrap.Alert.getOrCreateInstance(alert);
            if (bsAlert) bsAlert.close();
        });
    }, 6000);
});

// Helper for copying hex addresses to clipboard
function copyToClipboard(text, element) {
    navigator.clipboard.writeText(text).then(() => {
        const originalHtml = element.innerHTML;
        element.innerHTML = '<i class="fa-solid fa-check text-success"></i> Copied';
        setTimeout(() => {
            element.innerHTML = originalHtml;
        }, 2000);
    });
}
