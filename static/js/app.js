// ─── Init ─────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    loadInvestigations();

    const searchForm = document.getElementById('search-form');
    if (searchForm) {
        searchForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const targetInput = document.getElementById('target-input');
            const target = targetInput.value.trim();
            if (!target) return;

            try {
                const resp = await fetch('/api/v1/investigations', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target })
                });
                const data = await resp.json();
                if (data.status === 'success') {
                    targetInput.value = '';
                    showActiveInvestigationModal(data.investigation_id, target);
                    loadInvestigations();
                } else {
                    showToast('error', data.message || 'Failed to start investigation.');
                }
            } catch (err) {
                console.error(err);
                showToast('error', 'Network error — failed to start investigation.');
            }
        });
    }

    // Auto-refresh every 15 seconds while any investigation is running
    setInterval(async () => {
        const resp = await fetch('/api/v1/investigations').catch(() => null);
        if (!resp) return;
        const data = await resp.json().catch(() => null);
        if (data && data.status === 'success') {
            renderInvestigationsTable(data.data);
            updateStats(data.data);
        }
    }, 15000);
});

// ─── Load & Render ────────────────────────────────────────────────────────

async function loadInvestigations(params = {}) {
    try {
        const qs = new URLSearchParams(params).toString();
        const resp = await fetch(`/api/v1/investigations${qs ? '?' + qs : ''}`);
        const data = await resp.json();
        if (data.status === 'success') {
            renderInvestigationsTable(data.data);
            updateStats(data.data);
        }
    } catch (err) {
        console.error("Error loading investigations:", err);
    }
}

function updateStats(items) {
    const totalCount     = document.getElementById('stat-total');
    const runningCount   = document.getElementById('stat-running');
    const completedCount = document.getElementById('stat-completed');

    if (totalCount)     totalCount.textContent     = items.length;
    if (runningCount)   runningCount.textContent   = items.filter(i => i.status === 'running').length;
    if (completedCount) completedCount.textContent = items.filter(i => i.status === 'completed').length;
}

function renderInvestigationsTable(items) {
    const tbody = document.getElementById('investigations-tbody');
    if (!tbody) return;

    if (items.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:2rem">No investigations found. Start one above!</td></tr>`;
        return;
    }

    tbody.innerHTML = items.map(item => {
        const statusClass = item.status === 'completed' ? 'badge-success'
                          : item.status === 'running'   ? 'badge-running'
                          : item.status === 'failed'    ? 'badge-danger'
                          : 'badge-pending';

        const riskColor = item.risk_score > 70 ? 'var(--accent-red)'
                        : item.risk_score > 40 ? 'var(--accent-orange)'
                        : 'var(--accent-green)';

        const actions = item.status === 'completed'
            ? `<div style="display:flex;gap:6px;flex-wrap:wrap">
                 <a href="/graph/${item.id}" class="btn-primary" style="padding:4px 10px;font-size:0.8rem;text-decoration:none">Graph</a>
                 <button onclick="downloadReport('${item.id}','html')" class="btn-secondary" style="padding:4px 10px;font-size:0.8rem">HTML</button>
                 <button onclick="downloadReport('${item.id}','json')" class="btn-secondary" style="padding:4px 10px;font-size:0.8rem">JSON</button>
                 <button onclick="downloadReport('${item.id}','csv')"  class="btn-secondary" style="padding:4px 10px;font-size:0.8rem">CSV</button>
               </div>`
            : item.status === 'running'
            ? `<span style="color:var(--text-muted);font-size:0.85rem">${item.progress}% — running…</span>`
            : `<a href="/graph/${item.id}" class="btn-primary" style="padding:4px 10px;font-size:0.8rem;text-decoration:none">Graph</a>`;

        return `
        <tr style="cursor:pointer" onclick="showInvestigationDetail('${item.id}',event)">
            <td><code style="color:var(--accent-cyan)">${item.target}</code></td>
            <td><span class="badge" style="background:rgba(255,255,255,0.05)">${item.input_type}</span></td>
            <td><span class="badge ${statusClass}">${item.status}</span></td>
            <td><span style="font-weight:600;color:${riskColor}">${item.risk_score}/100</span></td>
            <td>${new Date(item.created_at).toLocaleString()}</td>
            <td onclick="event.stopPropagation()">${actions}</td>
        </tr>`;
    }).join('');
}

// ─── Report download ──────────────────────────────────────────────────────

async function downloadReport(invId, fmt) {
    const url = `/api/v1/investigations/${invId}/report?format=${fmt}`;
    try {
        const resp = await fetch(url);
        if (!resp.ok) { showToast('error', 'Report generation failed.'); return; }
        const blob = await resp.blob();
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `tri-netra-report-${invId.substring(0,8)}.${fmt}`;
        a.click();
        URL.revokeObjectURL(a.href);
        showToast('success', `${fmt.toUpperCase()} report downloaded.`);
    } catch (err) {
        console.error(err);
        showToast('error', 'Failed to download report.');
    }
}

// ─── Investigation Detail Modal ───────────────────────────────────────────

async function showInvestigationDetail(invId, event) {
    // Don't open if user clicked an action button
    if (event && event.target.closest('button,a')) return;

    let modal = document.getElementById('detail-modal');
    if (!modal) {
        modal = _createDetailModal();
        document.body.appendChild(modal);
    }
    document.getElementById('detail-content').innerHTML = `
        <div style="text-align:center;padding:3rem;color:var(--text-muted)">Loading…</div>`;
    modal.style.display = 'flex';

    try {
        const resp = await fetch(`/api/v1/investigations/${invId}`);
        const result = await resp.json();
        if (result.status !== 'success') { showToast('error', 'Failed to load detail.'); return; }
        _renderDetailModal(result.data);
    } catch (err) {
        document.getElementById('detail-content').innerHTML = `<p style="color:var(--accent-red)">Error loading data.</p>`;
    }
}

function _createDetailModal() {
    const m = document.createElement('div');
    m.id = 'detail-modal';
    m.style.cssText = 'display:none;position:fixed;inset:0;background:rgba(0,0,0,0.85);backdrop-filter:blur(10px);z-index:2000;align-items:center;justify-content:center;padding:1rem;overflow-y:auto';
    m.innerHTML = `
        <div class="glass-card" style="width:100%;max-width:900px;max-height:90vh;overflow-y:auto;position:relative">
            <button onclick="document.getElementById('detail-modal').style.display='none'"
                style="position:absolute;top:1rem;right:1rem;background:transparent;border:none;color:var(--text-muted);font-size:1.4rem;cursor:pointer;line-height:1">✕</button>
            <div id="detail-content"></div>
        </div>`;
    m.addEventListener('click', (e) => { if (e.target === m) m.style.display = 'none'; });
    return m;
}

function _renderDetailModal(inv) {
    const riskColor = inv.risk_score > 70 ? 'var(--accent-red)'
                    : inv.risk_score > 40 ? 'var(--accent-orange)'
                    : 'var(--accent-green)';

    const findingRows = (inv.findings || []).map(f => {
        const sevColors = {critical:'#ff0844',high:'#ff6b35',medium:'#ffb199',low:'#4facfe',info:'#94a3b8'};
        const c = sevColors[f.severity?.toLowerCase()] || '#94a3b8';
        const preview = JSON.stringify(f.data || {}).substring(0, 200);
        return `<tr>
            <td><span style="background:${c}20;color:${c};border:1px solid ${c}40;border-radius:4px;padding:2px 6px;font-size:0.75rem">${f.severity?.toUpperCase()}</span></td>
            <td>${f.type}</td><td>${f.source}</td>
            <td style="font-family:monospace;font-size:0.78em;color:var(--text-muted);word-break:break-all">${preview.replace(/</g,'&lt;')}</td>
        </tr>`;
    }).join('');

    const entityRows = (inv.entities || []).map(e =>
        `<tr>
            <td style="color:var(--accent-cyan);font-size:0.8rem">${e.type}</td>
            <td style="font-family:monospace;font-size:0.85em">${e.value}</td>
            <td style="color:${e.risk_score > 50 ? 'var(--accent-red)' : 'var(--text-muted)'}">${e.risk_score}</td>
         </tr>`
    ).join('');

    const modulePills = (inv.modules_executed || []).map(m =>
        `<span style="background:rgba(79,172,254,0.08);color:#4facfe;border:1px solid #4facfe20;border-radius:6px;padding:2px 8px;font-size:0.78rem;margin:2px">${m}</span>`
    ).join('');

    document.getElementById('detail-content').innerHTML = `
        <div style="padding:1.5rem">
            <h2 style="font-size:1.3rem;color:var(--accent-cyan);margin-bottom:1.5rem">
                🔍 Investigation Detail
            </h2>

            <!-- Meta -->
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem;margin-bottom:1.5rem">
                ${[
                    ['Target',      `<code>${inv.target}</code>`],
                    ['Input Type',  inv.input_type],
                    ['Status',      `<span style="color:${inv.status==='completed'?'var(--accent-green)':'var(--accent-orange)'}"><b>${inv.status}</b></span>`],
                    ['Risk Score',  `<span style="color:${riskColor};font-size:1.4rem;font-weight:700">${inv.risk_score}<small style="font-size:0.7em;color:var(--text-muted)">/100</small></span>`],
                    ['Findings',    inv.findings?.length || 0],
                    ['Entities',    inv.entities?.length || 0],
                    ['Started',     inv.started_at?.replace('T',' ').substring(0,19) || '—'],
                    ['Completed',   inv.completed_at?.replace('T',' ').substring(0,19) || '—'],
                ].map(([l,v]) => `<div style="background:rgba(0,0,0,0.25);border-radius:8px;padding:0.6rem 0.9rem">
                    <div style="font-size:0.72rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:3px">${l}</div>
                    <div>${v}</div></div>`).join('')}
            </div>

            <!-- Modules -->
            ${modulePills ? `<div style="margin-bottom:1.5rem">
                <div style="font-size:0.78rem;color:var(--text-muted);margin-bottom:6px">Modules executed</div>
                ${modulePills}</div>` : ''}

            <!-- Report buttons -->
            <div style="display:flex;gap:8px;margin-bottom:1.5rem;flex-wrap:wrap">
                <button onclick="downloadReport('${inv.id}','html')" class="btn-primary" style="padding:6px 16px;font-size:0.85rem">⬇ HTML Report</button>
                <button onclick="downloadReport('${inv.id}','json')" class="btn-secondary" style="padding:6px 16px;font-size:0.85rem">⬇ JSON</button>
                <button onclick="downloadReport('${inv.id}','csv')"  class="btn-secondary" style="padding:6px 16px;font-size:0.85rem">⬇ CSV</button>
                <a href="/graph/${inv.id}" class="btn-primary" style="padding:6px 16px;font-size:0.85rem;text-decoration:none">🕸 Graph</a>
            </div>

            <!-- Entities -->
            ${entityRows ? `
            <h3 style="font-size:1rem;color:var(--text-muted);margin-bottom:0.75rem">Entities (${inv.entities.length})</h3>
            <div style="overflow-x:auto;margin-bottom:1.5rem">
                <table style="width:100%;border-collapse:collapse;font-size:0.88rem">
                    <thead><tr style="background:rgba(0,0,0,0.3)">
                        <th style="padding:.5rem .8rem;text-align:left;color:#94a3b8;font-weight:500">Type</th>
                        <th style="padding:.5rem .8rem;text-align:left;color:#94a3b8;font-weight:500">Value</th>
                        <th style="padding:.5rem .8rem;text-align:right;color:#94a3b8;font-weight:500">Risk</th>
                    </tr></thead>
                    <tbody>${entityRows}</tbody>
                </table>
            </div>` : '<p style="color:var(--text-muted);margin-bottom:1.5rem">No entities discovered.</p>'}

            <!-- Findings -->
            ${findingRows ? `
            <h3 style="font-size:1rem;color:var(--text-muted);margin-bottom:0.75rem">Findings (${inv.findings.length})</h3>
            <div style="overflow-x:auto">
                <table style="width:100%;border-collapse:collapse;font-size:0.88rem">
                    <thead><tr style="background:rgba(0,0,0,0.3)">
                        <th style="padding:.5rem .8rem;color:#94a3b8;font-weight:500">Severity</th>
                        <th style="padding:.5rem .8rem;color:#94a3b8;font-weight:500">Type</th>
                        <th style="padding:.5rem .8rem;color:#94a3b8;font-weight:500">Source</th>
                        <th style="padding:.5rem .8rem;color:#94a3b8;font-weight:500">Data Preview</th>
                    </tr></thead>
                    <tbody>${findingRows}</tbody>
                </table>
            </div>` : '<p style="color:var(--text-muted)">No findings recorded.</p>'}
        </div>`;
}

// ─── Active scan modal (SSE) ──────────────────────────────────────────────

function showActiveInvestigationModal(invId, target) {
    const modal = document.getElementById('active-modal');
    if (!modal) return;

    document.getElementById('modal-target').textContent = target;
    document.getElementById('modal-status-text').textContent = "Initializing intelligence pipeline…";
    const pBar = document.getElementById('modal-pbar');
    if (pBar) pBar.style.width = '5%';

    modal.style.display = 'flex';

    const evtSource = new EventSource(`/api/v1/investigations/${invId}/stream`);
    evtSource.onmessage = (event) => {
        const data = JSON.parse(event.data);
        if (data.progress !== undefined && pBar) {
            pBar.style.width = `${data.progress}%`;
        }
        if (data.message) {
            document.getElementById('modal-status-text').textContent = data.message;
        }
        if (data.type === 'completed' || data.type === 'error') {
            evtSource.close();
            setTimeout(() => {
                modal.style.display = 'none';
                loadInvestigations();
                showToast(
                    data.type === 'completed' ? 'success' : 'error',
                    data.type === 'completed'
                        ? `Scan complete. Risk score: ${data.risk_score}/100`
                        : `Scan failed: ${data.message}`
                );
            }, 1500);
        }
    };
    evtSource.onerror = () => {
        evtSource.close();
        modal.style.display = 'none';
        loadInvestigations();
    };
}

// ─── Toast notifications ──────────────────────────────────────────────────

function showToast(type, message) {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.style.cssText = 'position:fixed;bottom:1.5rem;right:1.5rem;z-index:9999;display:flex;flex-direction:column;gap:8px';
        document.body.appendChild(container);
    }

    const toast = document.createElement('div');
    const bg = type === 'success' ? '#00e676' : type === 'error' ? '#ff0844' : '#4facfe';
    toast.style.cssText = `background:${bg}18;border:1px solid ${bg}50;color:${bg};padding:0.75rem 1.2rem;border-radius:10px;font-size:0.9rem;backdrop-filter:blur(10px);max-width:340px;box-shadow:0 4px 20px rgba(0,0,0,0.4);transition:all .3s ease;opacity:0;transform:translateY(10px)`;
    toast.textContent = message;
    container.appendChild(toast);

    requestAnimationFrame(() => {
        toast.style.opacity = '1';
        toast.style.transform = 'translateY(0)';
    });

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(10px)';
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}
