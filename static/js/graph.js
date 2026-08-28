function renderGraph(containerId, graphData) {
    if (!graphData || !graphData.nodes) return;

    const cy = cytoscape({
        container: document.getElementById(containerId),
        elements: graphData,

        style: [
            {
                selector: 'node',
                style: {
                    'background-color': function(ele) {
                        const type = ele.data('type');
                        if (type === 'domain') return '#00f2fe';
                        if (type === 'ip') return '#4facfe';
                        if (type === 'email') return '#7f00ff';
                        if (type === 'username') return '#ffb199';
                        if (type === 'onion_url') return '#ff0844';
                        return '#00e676';
                    },
                    'label': 'data(label)',
                    'color': '#ffffff',
                    'font-size': '12px',
                    'font-family': 'Outfit, sans-serif',
                    'text-valign': 'bottom',
                    'text-margin-y': 6,
                    'width': 36,
                    'height': 36,
                    'border-width': 2,
                    'border-color': 'rgba(255, 255, 255, 0.4)'
                }
            },
            {
                selector: 'edge',
                style: {
                    'width': 2,
                    'line-color': 'rgba(255, 255, 255, 0.2)',
                    'target-arrow-color': 'rgba(255, 255, 255, 0.4)',
                    'target-arrow-shape': 'triangle',
                    'curve-style': 'bezier',
                    'label': 'data(label)',
                    'color': '#94a3b8',
                    'font-size': '10px'
                }
            }
        ],

        layout: {
            name: 'cose',
            animate: true,
            padding: 50
        }
    });

    cy.on('tap', 'node', function(evt){
        const node = evt.target;
        const data = node.data();
        const detailsEl = document.getElementById('node-details');
        if (detailsEl) {
            detailsEl.innerHTML = `
                <div class="glass-card">
                    <h3 style="color: var(--accent-cyan);">${data.label}</h3>
                    <p><strong>Type:</strong> ${data.type}</p>
                    <p><strong>Risk Score:</strong> ${data.risk_score}/100</p>
                    <pre style="background: rgba(0,0,0,0.4); padding: 10px; border-radius: 8px; font-size: 0.85rem; margin-top: 10px;">${JSON.stringify(data.attributes, null, 2)}</pre>
                </div>
            `;
        }
    });
}
