#!/usr/bin/env python3
"""
Tri-Netra OSINT — Report Generation
Supports JSON, CSV, and HTML export formats.
"""

import csv
import io
import json
from datetime import datetime
from typing import Optional

from core.database import get_session, Investigation, Finding, Entity, EntityRelationship, Case


def _build_investigation_payload(inv_id: str) -> Optional[dict]:
    """Fetch all data for an investigation and build a unified payload dict."""
    db = get_session()
    try:
        inv = db.query(Investigation).filter_by(id=inv_id).first()
        if not inv:
            return None

        findings = db.query(Finding).filter_by(investigation_id=inv_id).all()
        entities = db.query(Entity).filter_by(investigation_id=inv_id).all()
        relationships = db.query(EntityRelationship).filter_by(investigation_id=inv_id).all()

        case_name = None
        if inv.case_id:
            c = db.query(Case).filter_by(id=inv.case_id).first()
            case_name = c.name if c else None

        return {
            "investigation": {
                "id": inv.id,
                "target": inv.seed_value,
                "input_type": inv.input_type,
                "status": inv.status,
                "progress": inv.progress,
                "risk_score": inv.risk_score,
                "tags": inv.tags or [],
                "modules_executed": inv.modules_executed or [],
                "case_name": case_name,
                "started_at": inv.start_time.isoformat() if inv.start_time else None,
                "completed_at": inv.end_time.isoformat() if inv.end_time else None,
                "summary": inv.summary,
            },
            "findings": [
                {
                    "id": f.id,
                    "type": f.finding_type,
                    "source": f.source,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "data": f.raw_data,
                    "created_at": f.created_at.isoformat() if f.created_at else None,
                }
                for f in findings
            ],
            "entities": [
                {
                    "id": e.id,
                    "value": e.value,
                    "type": e.type,
                    "risk_score": e.risk_score,
                    "attributes": e.attributes or {},
                    "first_seen": e.first_seen.isoformat() if e.first_seen else None,
                }
                for e in entities
            ],
            "relationships": [
                {
                    "id": r.id,
                    "source_entity_id": r.source_entity_id,
                    "target_entity_id": r.target_entity_id,
                    "relationship_type": r.relationship_type,
                    "confidence": r.confidence,
                }
                for r in relationships
            ],
            "generated_at": datetime.utcnow().isoformat(),
        }
    finally:
        db.close()


def generate_json(inv_id: str) -> Optional[str]:
    """Return pretty-printed JSON report string."""
    payload = _build_investigation_payload(inv_id)
    if payload is None:
        return None
    return json.dumps(payload, indent=2, default=str)


def generate_csv(inv_id: str) -> Optional[str]:
    """Return CSV string with findings as rows."""
    payload = _build_investigation_payload(inv_id)
    if payload is None:
        return None

    output = io.StringIO()
    writer = csv.writer(output)

    # Metadata header block
    inv = payload["investigation"]
    writer.writerow(["# Tri-Netra OSINT Report"])
    writer.writerow(["Target", inv["target"]])
    writer.writerow(["Input Type", inv["input_type"]])
    writer.writerow(["Status", inv["status"]])
    writer.writerow(["Risk Score", f"{inv['risk_score']}/100"])
    writer.writerow(["Started At", inv["started_at"] or ""])
    writer.writerow(["Completed At", inv["completed_at"] or ""])
    writer.writerow(["Modules", ", ".join(inv["modules_executed"])])
    writer.writerow([])

    # Findings section
    writer.writerow(["--- FINDINGS ---"])
    writer.writerow(["Type", "Source", "Severity", "Confidence", "Data Summary"])
    for f in payload["findings"]:
        data_str = json.dumps(f["data"], default=str)[:300]
        writer.writerow([f["type"], f["source"], f["severity"], f["confidence"], data_str])
    writer.writerow([])

    # Entities section
    writer.writerow(["--- ENTITIES ---"])
    writer.writerow(["Type", "Value", "Risk Score", "First Seen"])
    for e in payload["entities"]:
        writer.writerow([e["type"], e["value"], e["risk_score"], e["first_seen"] or ""])

    return output.getvalue()


def generate_html(inv_id: str) -> Optional[str]:
    """Return a self-contained HTML report string."""
    payload = _build_investigation_payload(inv_id)
    if payload is None:
        return None

    inv = payload["investigation"]
    findings = payload["findings"]
    entities = payload["entities"]

    risk = inv["risk_score"]
    risk_color = "#ff0844" if risk > 70 else ("#ffb199" if risk > 40 else "#00e676")

    # Severity badge colours
    sev_colors = {
        "critical": "#ff0844", "high": "#ff6b35",
        "medium": "#ffb199", "low": "#4facfe", "info": "#94a3b8"
    }

    findings_rows = ""
    for f in findings:
        sc = sev_colors.get(f["severity"].lower(), "#94a3b8")
        data_preview = json.dumps(f["data"], default=str)[:400].replace("<", "&lt;").replace(">", "&gt;")
        findings_rows += f"""
        <tr>
            <td><span class="badge" style="background:{sc}20;color:{sc};border:1px solid {sc}40">{f['severity'].upper()}</span></td>
            <td>{f['type']}</td>
            <td>{f['source']}</td>
            <td>{f['confidence']}</td>
            <td><code class="data-cell">{data_preview}</code></td>
        </tr>"""

    entity_rows = ""
    for e in entities:
        entity_rows += f"""
        <tr>
            <td><span class="badge" style="background:rgba(0,242,254,0.1);color:#00f2fe;border:1px solid #00f2fe30">{e['type']}</span></td>
            <td><code>{e['value']}</code></td>
            <td>{e['risk_score']}</td>
            <td>{e['first_seen'] or '—'}</td>
        </tr>"""

    modules_html = "".join(
        f'<span class="badge" style="background:rgba(79,172,254,0.1);color:#4facfe;border:1px solid #4facfe30;margin:2px">{m}</span>'
        for m in inv["modules_executed"]
    )

    tags_html = "".join(
        f'<span class="badge" style="background:rgba(127,0,255,0.1);color:#a855f7;border:1px solid #a855f730;margin:2px">{t}</span>'
        for t in inv["tags"]
    ) or "—"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Tri-Netra Report — {inv['target']}</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
        * {{ margin:0;padding:0;box-sizing:border-box; }}
        body {{ font-family:'Outfit',sans-serif;background:#0a0c14;color:#f0f4f8;min-height:100vh;padding:2rem; }}
        .header {{ text-align:center;padding:3rem 2rem;background:linear-gradient(135deg,rgba(0,242,254,0.08),rgba(127,0,255,0.08));border:1px solid rgba(255,255,255,0.06);border-radius:20px;margin-bottom:2rem; }}
        .logo {{ font-size:3rem;margin-bottom:0.5rem; }}
        h1 {{ font-size:2rem;font-weight:700;background:linear-gradient(135deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:0.5rem; }}
        .subtitle {{ color:#94a3b8;font-size:1rem; }}
        .card {{ background:rgba(18,22,36,0.75);border:1px solid rgba(255,255,255,0.08);border-radius:14px;padding:1.5rem;margin-bottom:1.5rem;backdrop-filter:blur(12px); }}
        h2 {{ font-size:1.2rem;font-weight:600;color:#4facfe;margin-bottom:1rem;display:flex;align-items:center;gap:8px; }}
        .meta-grid {{ display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem; }}
        .meta-item {{ background:rgba(0,0,0,0.2);border-radius:8px;padding:0.8rem 1rem; }}
        .meta-label {{ font-size:0.75rem;color:#94a3b8;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:0.25rem; }}
        .meta-value {{ font-size:1rem;font-weight:600;color:#f0f4f8;font-family:'JetBrains Mono',monospace; }}
        .risk-score {{ font-size:2.5rem;font-weight:700;color:{risk_color}; }}
        table {{ width:100%;border-collapse:collapse;font-size:0.9rem; }}
        th {{ text-align:left;padding:0.75rem 1rem;background:rgba(0,0,0,0.3);color:#94a3b8;font-weight:500;font-size:0.8rem;text-transform:uppercase;letter-spacing:0.05em; }}
        td {{ padding:0.75rem 1rem;border-bottom:1px solid rgba(255,255,255,0.04);vertical-align:top; }}
        tr:hover td {{ background:rgba(255,255,255,0.02); }}
        .badge {{ display:inline-block;padding:2px 8px;border-radius:6px;font-size:0.75rem;font-weight:600; }}
        code {{ font-family:'JetBrains Mono',monospace;color:#00f2fe;font-size:0.85em; }}
        .data-cell {{ color:#94a3b8;font-size:0.78em;word-break:break-all;white-space:pre-wrap; }}
        .footer {{ text-align:center;color:#94a3b8;font-size:0.85rem;margin-top:3rem;padding-top:1.5rem;border-top:1px solid rgba(255,255,255,0.06); }}
        @media print {{ body{{background:#fff;color:#000}} .card{{border:1px solid #ccc;background:#fff}} }}
    </style>
</head>
<body>
    <div class="header">
        <div class="logo">👁️</div>
        <h1>Tri-Netra OSINT Intelligence Report</h1>
        <p class="subtitle">Generated: {payload['generated_at']} UTC</p>
    </div>

    <div class="card">
        <h2>🎯 Investigation Summary</h2>
        <div class="meta-grid">
            <div class="meta-item"><div class="meta-label">Target</div><div class="meta-value">{inv['target']}</div></div>
            <div class="meta-item"><div class="meta-label">Input Type</div><div class="meta-value">{inv['input_type']}</div></div>
            <div class="meta-item"><div class="meta-label">Status</div><div class="meta-value">{inv['status'].upper()}</div></div>
            <div class="meta-item"><div class="meta-label">Risk Score</div><div class="risk-score">{inv['risk_score']}<span style="font-size:1rem;color:#94a3b8">/100</span></div></div>
            <div class="meta-item"><div class="meta-label">Started</div><div class="meta-value" style="font-size:0.85rem">{inv['started_at'] or '—'}</div></div>
            <div class="meta-item"><div class="meta-label">Completed</div><div class="meta-value" style="font-size:0.85rem">{inv['completed_at'] or '—'}</div></div>
            <div class="meta-item"><div class="meta-label">Case</div><div class="meta-value">{inv['case_name'] or '—'}</div></div>
            <div class="meta-item"><div class="meta-label">Findings</div><div class="meta-value">{len(findings)}</div></div>
        </div>
        <div style="margin-top:1rem">
            <div class="meta-label" style="margin-bottom:6px">Tags</div>{tags_html}
        </div>
        <div style="margin-top:1rem">
            <div class="meta-label" style="margin-bottom:6px">Modules Executed</div>{modules_html}
        </div>
    </div>

    <div class="card">
        <h2>🔍 Findings ({len(findings)})</h2>
        {'<p style="color:#94a3b8;text-align:center;padding:2rem">No findings recorded.</p>' if not findings else f'<div style="overflow-x:auto"><table><thead><tr><th>Severity</th><th>Type</th><th>Source</th><th>Confidence</th><th>Data</th></tr></thead><tbody>{findings_rows}</tbody></table></div>'}
    </div>

    <div class="card">
        <h2>🔗 Entities ({len(entities)})</h2>
        {'<p style="color:#94a3b8;text-align:center;padding:2rem">No entities discovered.</p>' if not entities else f'<div style="overflow-x:auto"><table><thead><tr><th>Type</th><th>Value</th><th>Risk</th><th>First Seen</th></tr></thead><tbody>{entity_rows}</tbody></table></div>'}
    </div>

    <div class="footer">
        <p>👁️ <strong>Tri-Netra OSINT Platform</strong> v3.5.0-PRO &copy; 2026 — Unified Threat Intelligence Engine</p>
        <p style="margin-top:0.4rem">Investigation ID: <code>{inv['id']}</code></p>
    </div>
</body>
</html>"""
