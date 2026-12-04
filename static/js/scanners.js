/**
 * CryptoSentinel – Scanner AJAX Handlers & Visual Multi-Step Telemetry
 */

function triggerScanWithSteps(formId, loadingId, resultId, steps) {
    const form = document.getElementById(formId);
    const loader = document.getElementById(loadingId);
    const resultBox = document.getElementById(resultId);
    const stepText = document.getElementById(loadingId + '-text');
    const progressBar = document.getElementById(loadingId + '-bar');

    if (!form || !loader) return;

    form.addEventListener('submit', (e) => {
        // Show loader, hide old result
        loader.style.display = 'block';
        if (resultBox) resultBox.style.display = 'none';

        let currentStep = 0;
        const totalSteps = steps.length;

        const interval = setInterval(() => {
            if (currentStep < totalSteps) {
                if (stepText) stepText.innerText = steps[currentStep];
                const pct = Math.round(((currentStep + 1) / totalSteps) * 100);
                if (progressBar) progressBar.style.width = pct + '%';
                currentStep++;
            } else {
                clearInterval(interval);
            }
        }, 350);
    });
}
