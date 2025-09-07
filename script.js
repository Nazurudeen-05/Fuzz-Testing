function startScan() {
    const targetUrl = document.getElementById('target-url').value;
    const methods = Array.from(document.querySelectorAll('input[name="method"]:checked'))
                        .map(m => m.value);
    const parameters = document.getElementById('parameters').value.split(',').map(p => p.trim());

    if (!targetUrl) {
        alert('Please enter a target URL');
        return;
    }

    document.querySelector('.loading').style.display = 'block';
    document.querySelector('.results-section').style.display = 'none';

    fetch('/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            url: targetUrl,
            methods: methods,
            params: parameters
        })
    })
    .then(response => response.json())
    .then(data => {
        document.querySelector('.loading').style.display = 'none';
        document.querySelector('.results-section').style.display = 'block';

        if (data.error) {
            alert('Error: ' + data.error);
            return;
        }

        updateStats(data);
        renderFindings(data.findings);
    })
    .catch(error => {
        document.querySelector('.loading').style.display = 'none';
        alert('Scan failed: ' + error.message);
    });
}

function updateStats(data) {
    document.getElementById('scan-time').textContent = data.time.toFixed(2) + 's';
    document.getElementById('total-requests').textContent = data.requests;
    document.getElementById('vuln-count').textContent = data.findings.length;
}

function renderFindings(findings) {
    const container = document.getElementById('findings-container');
    container.innerHTML = '';

    findings.forEach(finding => {
        const card = document.createElement('div');
        card.className = 'finding-card';
        card.innerHTML = `
            <h3>${finding.method} Request - Parameter: ${finding.param}</h3>
            <p><strong>Payload:</strong> ${finding.payload}</p>
            <p><strong>Status Code:</strong> ${finding.status}</p>
        `;
        container.appendChild(card);
    });
}
