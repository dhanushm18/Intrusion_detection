document.addEventListener('DOMContentLoaded', () => {
    // Navigation handlers
    const menuLinks = document.querySelectorAll('.sidebar-menu .menu-item a');
    const sections = document.querySelectorAll('.content-section');

    menuLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const targetSectionId = link.getAttribute('href').substring(1);
            
            // Update active menu link
            menuLinks.forEach(l => l.parentElement.classList.remove('active'));
            link.parentElement.classList.add('active');
            
            // Switch sections
            sections.forEach(section => {
                if (section.id === targetSectionId) {
                    section.classList.remove('d-none');
                } else {
                    section.classList.add('d-none');
                }
            });
        });
    });

    // File Upload handling
    const uploadZone = document.getElementById('uploadZone');
    const fileInput = document.getElementById('fileInput');
    const loadingOverlay = document.getElementById('loadingOverlay');
    const resultsContainer = document.getElementById('resultsContainer');
    const dashboardMetrics = document.getElementById('dashboardMetrics');

    if (uploadZone) {
        uploadZone.addEventListener('click', () => fileInput.click());

        uploadZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            uploadZone.style.borderColor = 'var(--neon-cyan)';
            uploadZone.style.background = 'rgba(0, 242, 254, 0.05)';
        });

        uploadZone.addEventListener('dragleave', () => {
            uploadZone.style.borderColor = 'var(--cyber-border)';
            uploadZone.style.background = 'rgba(13, 22, 43, 0.3)';
        });

        uploadZone.addEventListener('drop', (e) => {
            e.preventDefault();
            uploadZone.style.borderColor = 'var(--cyber-border)';
            uploadZone.style.background = 'rgba(13, 22, 43, 0.3)';
            if (e.dataTransfer.files.length > 0) {
                handleFileUpload(e.dataTransfer.files[0]);
            }
        });

        fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                handleFileUpload(e.target.files[0]);
            }
        });
    }

    // Chart instances
    let charts = {};

    function handleFileUpload(file) {
        if (!file.name.endsWith('.csv') && !file.name.endsWith('.txt')) {
            alert('Please upload a valid CSV or TXT file.');
            return;
        }

        const formData = new FormData();
        formData.append('file', file);

        // Show spinner
        loadingOverlay.classList.add('active');

        fetch('/upload', {
            method: 'POST',
            body: formData
        })
        .then(response => {
            if (!response.ok) {
                return response.json().then(err => { throw err; });
            }
            return response.json();
        })
        .then(data => {
            // Hide spinner
            loadingOverlay.classList.remove('active');
            
            // Unlock sidebar menu items
            document.querySelectorAll('.nav-locked').forEach(el => {
                el.classList.remove('d-none');
            });

            // Show metrics and results
            dashboardMetrics.classList.remove('d-none');
            resultsContainer.classList.remove('d-none');

            // Update Metric Cards
            document.getElementById('metricTotal').innerText = data.stats.total;
            document.getElementById('metricNormal').innerText = data.stats.normal;
            document.getElementById('metricAttack').innerText = data.stats.attack;
            document.getElementById('metricAccuracy').innerText = (data.stats.model_accuracy * 100).toFixed(1) + '%';

            // Update AI Briefing Summary
            document.getElementById('aiSecurityBriefingText').innerText = data.summary;

            // Populate table
            populateResultsTable(data.predictions);

            // Render Charts
            renderCharts(data.chart_data);

            // Populate Alerts list
            populateRecentAlerts(data.predictions);

            // Clear AI Assistant console
            clearTerminal();
            typeInTerminal('System ready. Select a record from the table or alerts to analyze with AI Security Assistant.');
        })
        .catch(error => {
            loadingOverlay.classList.remove('active');
            alert('Upload failed: ' + (error.error || error.message || 'Unknown error'));
            console.error('Upload Error:', error);
        });
    }

    // Populate the results table
    let selectedRecord = null;
    
    function populateResultsTable(predictions) {
        const tbody = document.getElementById('resultsTableBody');
        tbody.innerHTML = '';

        predictions.forEach((row, idx) => {
            const tr = document.createElement('tr');
            tr.dataset.index = idx;
            tr.style.cursor = 'pointer';

            // Choose severity badge class
            let badgeClass = 'badge-safe';
            if (row.severity === 'Medium') badgeClass = 'badge-medium';
            else if (row.severity === 'High') badgeClass = 'badge-high';
            else if (row.severity === 'Critical') badgeClass = 'badge-critical';

            tr.innerHTML = `
                <td>${idx + 1}</td>
                <td><span class="badge badge-cyber ${badgeClass}">${row.severity}</span></td>
                <td>${row.attack_type}</td>
                <td>${(row.confidence * 100).toFixed(1)}%</td>
                <td>${row.protocol_type}</td>
                <td>${row.service}</td>
                <td>${row.flag}</td>
                <td>${row.src_bytes}</td>
                <td>${row.dst_bytes}</td>
            `;

            tr.addEventListener('click', () => {
                // Highlight row
                document.querySelectorAll('#resultsTableBody tr').forEach(r => r.classList.remove('selected'));
                tr.classList.add('selected');
                
                // Set selected record
                selectedRecord = row;
                
                // Show record preview in AI side panel
                document.getElementById('selectedRecordPreview').innerHTML = `
                    <strong>Record #${idx + 1} Selected:</strong> 
                    Type: <span class="text-danger">${row.attack_type}</span> | 
                    Protocol: <span>${row.protocol_type}</span> | 
                    Src Bytes: <span>${row.src_bytes}</span> | 
                    Dst Bytes: <span>${row.dst_bytes}</span>
                `;
                document.getElementById('btnExplainThreat').disabled = false;
            });

            tbody.appendChild(tr);
        });
    }

    // Populate recent alerts
    function populateRecentAlerts(predictions) {
        const alertsList = document.getElementById('recentAlertsList');
        alertsList.innerHTML = '';

        // Filter attacks only
        const attacks = predictions.filter(p => p.prediction_class === 0);
        
        if (attacks.length === 0) {
            alertsList.innerHTML = '<div class="text-muted p-3">No threat alerts detected. Safe network status.</div>';
            return;
        }

        // Show top 6 alerts
        attacks.slice(0, 6).forEach((alertRow, i) => {
            const div = document.createElement('div');
            div.className = 'd-flex align-items-center justify-content-between border-bottom border-secondary py-2 px-1';
            
            let badgeClass = 'badge-high';
            if (alertRow.severity === 'Critical') badgeClass = 'badge-critical';
            else if (alertRow.severity === 'Medium') badgeClass = 'badge-medium';

            div.innerHTML = `
                <div>
                    <span class="badge badge-cyber ${badgeClass} me-2">${alertRow.severity}</span>
                    <strong>${alertRow.attack_type}</strong> 
                    <span class="text-muted text-small d-block">Protocol: ${alertRow.protocol_type} | Service: ${alertRow.service}</span>
                </div>
                <button class="btn btn-sm btn-outline-info py-0 px-2" style="font-size: 0.75rem;">Investigate</button>
            `;

            // Row click handling in alert panel
            div.querySelector('button').addEventListener('click', () => {
                selectedRecord = alertRow;
                document.getElementById('selectedRecordPreview').innerHTML = `
                    <strong>Alert Record Selected:</strong> 
                    Type: <span class="text-danger">${alertRow.attack_type}</span> | 
                    Protocol: <span>${alertRow.protocol_type}</span> | 
                    Src Bytes: <span>${alertRow.src_bytes}</span>
                `;
                document.getElementById('btnExplainThreat').disabled = false;
                
                // Automatically switch to AI tab and trigger explanation
                document.querySelector('a[href="#ai-assistant"]').click();
                triggerAIExplanation();
            });

            alertsList.appendChild(div);
        });
    }

    // Render charts
    function renderCharts(chartData) {
        // Destroy existing charts to prevent overlaps
        Object.keys(charts).forEach(key => charts[key].destroy());

        // 1. Attack vs Normal Pie Chart
        const ctxPie = document.getElementById('chartThreatPie').getContext('2d');
        charts.pie = new Chart(ctxPie, {
            type: 'doughnut',
            data: {
                labels: ['Safe Traffic', 'Threats / Attacks'],
                datasets: [{
                    data: [chartData.pie.normal, chartData.pie.attack],
                    backgroundColor: ['#00f5a0', '#ff3366'],
                    borderColor: '#060913',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'bottom', labels: { color: '#94a3b8', font: { family: 'Outfit' } } }
                }
            }
        });

        // 2. Attack Breakdown Bar Chart
        const ctxBar = document.getElementById('chartAttackBar').getContext('2d');
        charts.bar = new Chart(ctxBar, {
            type: 'bar',
            data: {
                labels: Object.keys(chartData.bar),
                datasets: [{
                    label: 'Records Count',
                    data: Object.values(chartData.bar),
                    backgroundColor: ['#00f5a0', '#ff3366', '#ff9f43', '#b33771', '#ff4757'],
                    borderWidth: 0,
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: { ticks: { color: '#94a3b8' }, grid: { color: 'rgba(148, 163, 184, 0.05)' } },
                    y: { ticks: { color: '#94a3b8' }, grid: { color: 'rgba(148, 163, 184, 0.05)' } }
                }
            }
        });

        // 3. Protocol Distribution
        const ctxProto = document.getElementById('chartProtoBar').getContext('2d');
        charts.proto = new Chart(ctxProto, {
            type: 'polarArea',
            data: {
                labels: Object.keys(chartData.protocols),
                datasets: [{
                    data: Object.values(chartData.protocols),
                    backgroundColor: ['rgba(0, 242, 254, 0.6)', 'rgba(0, 114, 255, 0.6)', 'rgba(255, 51, 102, 0.6)'],
                    borderColor: '#0d1222',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'bottom', labels: { color: '#94a3b8' } }
                },
                scales: {
                    r: { ticks: { display: false }, grid: { color: 'rgba(148, 163, 184, 0.05)' } }
                }
            }
        });

        // 4. Trend line (Running record index vs count of alerts)
        const ctxTrend = document.getElementById('chartTrendLine').getContext('2d');
        charts.trend = new Chart(ctxTrend, {
            type: 'line',
            data: {
                labels: chartData.trend.labels,
                datasets: [{
                    label: 'Threat Count Trend',
                    data: chartData.trend.data,
                    borderColor: '#00f2fe',
                    backgroundColor: 'rgba(0, 242, 254, 0.05)',
                    fill: true,
                    tension: 0.4,
                    borderWidth: 2,
                    pointRadius: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: { ticks: { color: '#94a3b8', maxTicksLimit: 10 }, grid: { color: 'rgba(148, 163, 184, 0.05)' } },
                    y: { ticks: { color: '#94a3b8', stepSize: 1 }, grid: { color: 'rgba(148, 163, 184, 0.05)' } }
                }
            }
        });
    }

    // AI Assistant terminal functions
    const terminalBody = document.getElementById('terminalBody');
    const btnExplainThreat = document.getElementById('btnExplainThreat');
    const chatForm = document.getElementById('chatForm');
    const chatInput = document.getElementById('chatInput');

    if (btnExplainThreat) {
        btnExplainThreat.addEventListener('click', triggerAIExplanation);
    }

    if (chatForm) {
        chatForm.addEventListener('submit', (e) => {
            e.preventDefault();
            const text = chatInput.value.trim();
            if (!text) return;

            // Clear input
            chatInput.value = '';

            // Print the query inside terminal
            clearTerminal();
            typeInTerminal(`QUERY: ${text}\n\nRunning analysis...`);

            // Disable input while querying
            chatInput.disabled = true;

            fetch('/ai-query', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    question: text,
                    record: selectedRecord // pass active selected record context (can be null)
                })
            })
            .then(response => response.json())
            .then(data => {
                chatInput.disabled = false;
                clearTerminal();
                typeInTerminal(data.answer);
                chatInput.focus();
            })
            .catch(error => {
                chatInput.disabled = false;
                clearTerminal();
                typeInTerminal('CRITICAL ERROR: Connection to OpenAI API failed. Please verify your internet connection and API key configuration in .env file.');
                console.error('AI Chat Error:', error);
                chatInput.focus();
            });
        });
    }

    function triggerAIExplanation() {
        if (!selectedRecord) return;

        clearTerminal();
        typeInTerminal('Initializing AI Forensic Analysis...');
        
        btnExplainThreat.disabled = true;

        fetch('/ai-assist', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ record: selectedRecord })
        })
        .then(response => response.json())
        .then(data => {
            btnExplainThreat.disabled = false;
            clearTerminal();
            
            // Format markdown-like bullet points to clean terminal display
            let cleanResponse = data.explanation;
            typeInTerminal(cleanResponse);
        })
        .catch(error => {
            btnExplainThreat.disabled = false;
            clearTerminal();
            typeInTerminal('CRITICAL ERROR: Connection to OpenAI API failed. Please verify your internet connection and API key configuration in .env file.');
            console.error('AI Error:', error);
        });
    }

    function clearTerminal() {
        terminalBody.innerHTML = '';
    }

    function typeInTerminal(text) {
        const terminalLine = document.createElement('div');
        terminalLine.className = 'terminal-line mb-3';
        
        const promptSpan = document.createElement('span');
        promptSpan.className = 'terminal-prompt';
        promptSpan.innerText = 'antigravity-ids$';
        
        const contentSpan = document.createElement('span');
        contentSpan.className = 'terminal-content';
        
        terminalLine.appendChild(promptSpan);
        terminalLine.appendChild(contentSpan);
        terminalBody.appendChild(terminalLine);
        
        let index = 0;
        // Simple speed typing effect
        const charsPerTick = 3;
        
        function type() {
            if (index < text.length) {
                contentSpan.innerHTML += text.substr(index, charsPerTick).replace(/\n/g, '<br>');
                index += charsPerTick;
                terminalBody.scrollTop = terminalBody.scrollHeight;
                setTimeout(type, 15);
            }
        }
        
        type();
    }
});
