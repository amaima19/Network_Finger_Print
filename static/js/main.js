document.addEventListener('DOMContentLoaded', () => {
    // DOM Elements
    const modeSingleBtn = document.getElementById('mode-single');
    const modeCompareBtn = document.getElementById('mode-compare');
    const singleInputGroup = document.getElementById('single-input-group');
    const compareInputGroup = document.getElementById('compare-input-group');
    const analyzeBtn = document.getElementById('analyze-btn');
    const compareBtn = document.getElementById('compare-btn');
    const urlInput = document.getElementById('url-input');
    const url1Input = document.getElementById('url1-input');
    const url2Input = document.getElementById('url2-input');
    const resultsContainer = document.getElementById('results-container');
    const cardsGrid = document.getElementById('cards-grid');
    const statusIndicator = document.getElementById('status-indicator');
    const statusText = document.getElementById('status-text');
    const errorMessage = document.getElementById('error-message');
    const diffSection = document.getElementById('diff-section');
    const diffGrid = document.getElementById('diff-grid');

    let charts = {};

    // Mode Switching
    modeSingleBtn.addEventListener('click', () => {
        modeSingleBtn.classList.add('active');
        modeCompareBtn.classList.remove('active');
        singleInputGroup.classList.remove('hidden');
        compareInputGroup.classList.add('hidden');
        resetUI();
    });

    modeCompareBtn.addEventListener('click', () => {
        modeCompareBtn.classList.add('active');
        modeSingleBtn.classList.remove('active');
        compareInputGroup.classList.remove('hidden');
        singleInputGroup.classList.add('hidden');
        resetUI();
    });

    // Action Handlers
    analyzeBtn.addEventListener('click', async () => {
        const url = urlInput.value.trim();
        if (!validateURL(url)) return;
        
        showLoading('Capturing packets... (10s)');
        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });
            
            statusText.innerText = 'Extracting features...';
            const data = await response.json();
            if (data.error) throw new Error(data.error);
            
            statusText.innerText = 'Generating fingerprint...';
            displayResults([data]);
        } catch (err) {
            showError(err.message);
        } finally {
            hideLoading();
        }
    });

    compareBtn.addEventListener('click', async () => {
        const url1 = url1Input.value.trim();
        const url2 = url2Input.value.trim();
        if (!validateURL(url1) || !validateURL(url2)) return;

        showLoading('Capturing first site... (10s)');
        try {
            const response = await fetch('/api/compare', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url1, url2 })
            });
            
            statusText.innerText = 'Processing comparison data...';
            const data = await response.json();
            if (data.error) throw new Error(data.error);

            displayResults(data.fingerprints, data.diff);
        } catch (err) {
            showError(err.message);
        } finally {
            hideLoading();
        }
    });

    // Helper Functions
    function validateURL(url) {
        if (!url) {
            showError('Please enter a website URL');
            return false;
        }
        
        // FR-1: JavaScript validation checks that it starts with http:// or https://
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            showError('URL must start with http:// or https://');
            return false;
        }

        try {
            const parsed = new URL(url);
            if (!parsed.hostname.includes('.')) {
                showError('Invalid domain format (e.g., https://example.com)');
                return false;
            }
            return true;
        } catch (e) {
            showError('Invalid URL format. Use https://example.com');
            return false;
        }
    }

    function showLoading(text) {
        statusText.innerText = text;
        statusIndicator.classList.remove('hidden');
        errorMessage.classList.add('hidden');
        resultsContainer.classList.add('hidden');
    }

    function hideLoading() {
        statusIndicator.classList.add('hidden');
    }

    function showError(msg) {
        errorMessage.innerText = msg;
        errorMessage.classList.remove('hidden');
    }

    function resetUI() {
        errorMessage.classList.add('hidden');
        resultsContainer.classList.add('hidden');
    }

    function displayResults(fingerprints, diff = null) {
        resultsContainer.classList.remove('hidden');
        cardsGrid.innerHTML = '';
        
        fingerprints.forEach((fp, idx) => {
            if (fp.error) {
                cardsGrid.innerHTML += `<div class="glass fingerprint-card error"><h3>Error: ${fp.site_url}</h3><p>${fp.error}</p></div>`;
                return;
            }
            
            // Helper for comparison colors (FR-6)
            const getCompClass = (val, otherVal) => {
                if (fingerprints.length < 2 || val === otherVal) return '';
                return val > otherVal ? 'red' : 'green';
            };

            const otherFp = fingerprints[1 - idx];
            const hasOther = fingerprints.length === 2 && !otherFp.error;

            const card = document.createElement('div');
            card.className = 'glass fingerprint-card';
            card.innerHTML = `
                <div class="card-header">
                    <span class="stat-label">Fingerprint for</span>
                    <h2>${fp.site_url}</h2>
                </div>
                <div class="stats-list">
                    <div class="stat-item">
                        <span class="stat-label">Total Packets</span>
                        <span class="stat-value ${hasOther ? getCompClass(fp.total_packets, otherFp.total_packets) : ''}">${fp.total_packets.toLocaleString()}</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-label">Data Volume</span>
                        <span class="stat-value ${hasOther ? getCompClass(fp.total_bytes, otherFp.total_bytes) : ''}">${(fp.total_bytes / 1024).toFixed(2)} KB</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-label">Top Protocol</span>
                        <span class="stat-value">${fp.top_protocol}</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-label">Unique Hosts</span>
                        <span class="stat-value ${hasOther ? getCompClass(fp.unique_ips.length, otherFp.unique_ips.length) : ''}">${fp.unique_ips.length}</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-label">Mean Pkt Size</span>
                        <span class="stat-value ${hasOther ? getCompClass(fp.mean_packet_size, otherFp.mean_packet_size) : ''}">${fp.mean_packet_size} B</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-label">Capture Time</span>
                        <span class="stat-value">${fp.capture_timestamp.split(' ')[1]}</span>
                    </div>
                </div>
                <div class="behavior-badge">Behavior: <strong>${fp.behavior_label}</strong> (${fp.confidence}%)</div>
                <div class="dns-section">
                    <span class="stat-label">DNS Queries</span>
                    <div class="dns-list">
                        ${fp.dns_queries.length > 0 
                            ? fp.dns_queries.slice(0, 8).map(q => `<span class="dns-tag">${q.replace(/\.$/, '')}</span>`).join('') 
                            : '<span class="text-muted">None detected</span>'}
                        ${fp.dns_queries.length > 8 ? `<span class="dns-tag more">+${fp.dns_queries.length - 8} more</span>` : ''}
                    </div>
                </div>
            `;
            cardsGrid.appendChild(card);
        });

        if (diff && Object.keys(diff).length > 0) {
            renderDiff(diff, fingerprints);
        } else {
            diffSection.classList.add('hidden');
        }

        renderCharts(fingerprints);
    }

    function renderDiff(diff, fingerprints) {
        diffSection.classList.remove('hidden');
        
        // 1. Update winner cards
        diffGrid.innerHTML = `
            <div class="diff-item">
                <span class="stat-label">Higher Volume</span>
                <div class="diff-winner red">${diff.more_bytes}</div>
            </div>
            <div class="diff-item">
                <span class="stat-label">More Packets</span>
                <div class="diff-winner red">${diff.more_packets}</div>
            </div>
            <div class="diff-item">
                <span class="stat-label">Larger Average Size</span>
                <div class="diff-winner red">${diff.larger_packets}</div>
            </div>
            <div class="diff-item">
                <span class="stat-label">Broader Infrastructure</span>
                <div class="diff-winner red">${diff.more_hosts}</div>
            </div>
        `;

        // 2. Update comparison table
        const validFps = fingerprints.filter(fp => !fp.error);
        if (validFps.length < 2) return;

        const tableHeader = document.getElementById('table-header');
        const tableBody = document.getElementById('table-body');

        tableHeader.innerHTML = '<th>Metric</th>';
        validFps.forEach(fp => {
            tableHeader.innerHTML += `<th>${new URL(fp.site_url).hostname}</th>`;
        });

        const metrics = [
            { label: 'Total Packets', key: 'total_packets', format: v => v.toLocaleString() },
            { label: 'Total Bytes', key: 'total_bytes', format: v => `${(v / 1024).toFixed(2)} KB` },
            { label: 'Mean Packet Size', key: 'mean_packet_size', format: v => `${v} B` },
            { label: 'Max Packet Size', key: 'max_packet_size', format: v => `${v} B` },
            { label: 'Unique IPs', key: 'unique_ips', format: v => v.length },
            { label: 'Top Protocol', key: 'top_protocol', format: v => v },
            { label: 'Behavior', key: 'behavior_label', format: v => v }
        ];

        tableBody.innerHTML = '';
        metrics.forEach(m => {
            let row = `<tr><td>${m.label}</td>`;
            validFps.forEach(fp => {
                row += `<td>${m.format(fp[m.key])}</td>`;
            });
            row += '</tr>';
            tableBody.innerHTML += row;
        });
    }

    function renderCharts(fingerprints) {
        // Destroy existing charts
        Object.values(charts).forEach(c => c.destroy());
        charts = {};

        const validFps = fingerprints.filter(fp => !fp.error);
        if (validFps.length === 0) return;

        const firstFp = validFps[0];
        const protoContainer2 = document.getElementById('proto-container-2');
        const protoLabel1 = document.getElementById('proto-label-1');
        const protoLabel2 = document.getElementById('proto-label-2');

        // 1. Protocol Pie Charts
        validFps.forEach((fp, i) => {
            const canvasId = i === 0 ? 'protocolChart' : 'protocolChart2';
            const labelId = i === 0 ? protoLabel1 : protoLabel2;
            const chartKey = i === 0 ? 'protocol' : 'protocol2';

            if (i === 1) protoContainer2.classList.remove('hidden');
            labelId.innerText = `Protocols: ${new URL(fp.site_url).hostname}`;

            const protoLabels = Object.keys(fp.protocol_distribution);
            const protoData = Object.values(fp.protocol_distribution);
            
            charts[chartKey] = new Chart(document.getElementById(canvasId), {
                type: 'doughnut',
                data: {
                    labels: protoLabels,
                    datasets: [{
                        data: protoData,
                        backgroundColor: ['#6366f1', '#a855f7', '#ec4899', '#f59e0b', '#10b981', '#3b82f6', '#ef4444'],
                        borderWidth: 0
                    }]
                },
                options: { 
                    responsive: true, 
                    maintainAspectRatio: false, 
                    plugins: { 
                        legend: { position: 'bottom', labels: { color: '#94a3b8', boxWidth: 10, font: { size: 10 } } } 
                    } 
                }
            });
        });

        if (validFps.length === 1) {
            protoContainer2.classList.add('hidden');
            protoLabel1.innerText = 'Protocol Distribution';
        }

        // 2. Packet Size Histogram
        const sizeLabels = Object.keys(firstFp.size_histogram);
        const datasets = validFps.map((fp, i) => ({
            label: fp.site_url,
            data: Object.values(fp.size_histogram),
            backgroundColor: i === 0 ? 'rgba(99, 102, 241, 0.7)' : 'rgba(168, 85, 247, 0.7)',
            borderRadius: 5
        }));

        charts.size = new Chart(document.getElementById('sizeHistogram'), {
            type: 'bar',
            data: { labels: sizeLabels, datasets },
            options: { 
                responsive: true, 
                maintainAspectRatio: false, 
                scales: { 
                    y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
                    x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
                },
                plugins: { legend: { labels: { color: '#94a3b8' } } }
            }
        });

        // 3. Traffic Timeline
        const maxLen = Math.max(...validFps.map(fp => fp.traffic_timeline.length));
        const timelineLabels = Array.from({length: maxLen}, (_, i) => `${i}s`);
        const timelineDatasets = validFps.map((fp, i) => ({
            label: fp.site_url,
            data: fp.traffic_timeline,
            borderColor: i === 0 ? '#6366f1' : '#a855f7',
            backgroundColor: i === 0 ? 'rgba(99, 102, 241, 0.1)' : 'rgba(168, 85, 247, 0.1)',
            fill: true,
            tension: 0.4
        }));

        charts.timeline = new Chart(document.getElementById('timelineChart'), {
            type: 'line',
            data: { labels: timelineLabels, datasets: timelineDatasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { title: { display: true, text: 'Bytes', color: '#94a3b8' }, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
                    x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
                },
                plugins: { legend: { labels: { color: '#94a3b8' } } }
            }
        });
    }
});
