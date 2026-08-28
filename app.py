#!/usr/bin/env python3
"""
Tri-Netra OSINT — Advanced Platform
Flask REST API v2 + Web Dashboard + SSE Live Streaming
"""

import json
import logging
import queue
from datetime import datetime
from flask import Flask, render_template, request, jsonify, Response
from flask_cors import CORS

from core.config import config
from core.database import init_db, get_session, Investigation, Finding, Entity, EntityRelationship, Case
from core.engine import engine
from core.graph_engine import GraphEngine
from core.reporter import generate_json, generate_csv, generate_html
from modules import ALL_MODULES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder='templates', static_folder='static')
app.config['SECRET_KEY'] = config.security.secret_key
CORS(app, origins=config.security.cors_origins)

# Initialize Database Schema
with app.app_context():
    try:
        init_db()
        logger.info("Database initialized successfully.")
    except Exception as e:
        logger.error(f"Database setup error: {e}")

# ============================================================================
# WEB INTERFACE ROUTES
# ============================================================================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/cases')
def cases_page():
    return render_template('cases.html')

@app.route('/graph/<investigation_id>')
def graph_page(investigation_id: str):
    return render_template('graph.html', investigation_id=investigation_id)

@app.route('/modules')
def modules_page():
    return render_template('modules.html')

# ============================================================================
# REST API ENDPOINTS
# ============================================================================

@app.route('/api/v1/health', methods=['GET'])
def health():
    return jsonify({
        "status": "ok",
        "app": config.app_name,
        "version": config.app_version,
        "timestamp": datetime.utcnow().isoformat()
    })

# ─── Investigations ──────────────────────────────────────────────────────────

@app.route('/api/v1/investigations', methods=['GET'])
def get_investigations():
    """List investigations with optional filtering."""
    db = get_session()
    try:
        query = db.query(Investigation)

        # Optional filters
        status_filter = request.args.get('status')
        input_type_filter = request.args.get('input_type')
        if status_filter:
            query = query.filter(Investigation.status == status_filter)
        if input_type_filter:
            query = query.filter(Investigation.input_type == input_type_filter)

        query = query.order_by(Investigation.start_time.desc())

        # Pagination
        try:
            limit = int(request.args.get('limit', 100))
            offset = int(request.args.get('offset', 0))
        except ValueError:
            limit, offset = 100, 0

        total = query.count()
        investigations = query.offset(offset).limit(limit).all()

        data = [{
            "id": inv.id,
            "target": inv.seed_value,
            "input_type": inv.input_type,
            "status": inv.status,
            "progress": inv.progress,
            "risk_score": inv.risk_score,
            "tags": inv.tags or [],
            "modules_executed": inv.modules_executed or [],
            "created_at": inv.start_time.isoformat(),
            "completed_at": inv.end_time.isoformat() if inv.end_time else None
        } for inv in investigations]

        return jsonify({"status": "success", "total": total, "limit": limit, "offset": offset, "data": data})
    finally:
        db.close()


@app.route('/api/v1/investigations', methods=['POST'])
def create_investigation():
    data = request.get_json() or {}
    target = data.get('target')
    if not target:
        return jsonify({"status": "error", "message": "Target parameter is required"}), 400

    inv_id = engine.start_investigation(
        target=target,
        case_id=data.get('case_id'),
        selected_modules=data.get('modules'),
        tags=data.get('tags', [])
    )

    return jsonify({
        "status": "success",
        "investigation_id": inv_id,
        "message": f"Investigation launched for {target}"
    }), 201


@app.route('/api/v1/investigations/<inv_id>', methods=['GET'])
def get_investigation(inv_id: str):
    """Get full detail for a single investigation."""
    db = get_session()
    try:
        inv = db.query(Investigation).filter_by(id=inv_id).first()
        if not inv:
            return jsonify({"status": "error", "message": "Investigation not found"}), 404

        findings = db.query(Finding).filter_by(investigation_id=inv_id).all()
        entities = db.query(Entity).filter_by(investigation_id=inv_id).all()
        relationships = db.query(EntityRelationship).filter_by(investigation_id=inv_id).all()

        case_name = None
        if inv.case_id:
            c = db.query(Case).filter_by(id=inv.case_id).first()
            case_name = c.name if c else None

        return jsonify({
            "status": "success",
            "data": {
                "id": inv.id,
                "target": inv.seed_value,
                "input_type": inv.input_type,
                "status": inv.status,
                "progress": inv.progress,
                "risk_score": inv.risk_score,
                "summary": inv.summary,
                "tags": inv.tags or [],
                "modules_executed": inv.modules_executed or [],
                "case_id": inv.case_id,
                "case_name": case_name,
                "started_at": inv.start_time.isoformat(),
                "completed_at": inv.end_time.isoformat() if inv.end_time else None,
                "findings": [{
                    "id": f.id,
                    "type": f.finding_type,
                    "source": f.source,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "data": f.raw_data,
                    "created_at": f.created_at.isoformat() if f.created_at else None
                } for f in findings],
                "entities": [{
                    "id": e.id,
                    "value": e.value,
                    "type": e.type,
                    "risk_score": e.risk_score,
                    "attributes": e.attributes or {},
                    "first_seen": e.first_seen.isoformat() if e.first_seen else None
                } for e in entities],
                "relationships": [{
                    "source_entity_id": r.source_entity_id,
                    "target_entity_id": r.target_entity_id,
                    "relationship_type": r.relationship_type,
                    "confidence": r.confidence
                } for r in relationships]
            }
        })
    finally:
        db.close()


@app.route('/api/v1/investigations/<inv_id>/status', methods=['GET'])
def get_investigation_status(inv_id: str):
    """Lightweight status + progress poll endpoint."""
    db = get_session()
    try:
        inv = db.query(Investigation).filter_by(id=inv_id).first()
        if not inv:
            return jsonify({"status": "error", "message": "Investigation not found"}), 404

        finding_count = db.query(Finding).filter_by(investigation_id=inv_id).count()
        entity_count = db.query(Entity).filter_by(investigation_id=inv_id).count()

        return jsonify({
            "status": "success",
            "data": {
                "id": inv.id,
                "target": inv.seed_value,
                "status": inv.status,
                "progress": inv.progress,
                "risk_score": inv.risk_score,
                "findings_count": finding_count,
                "entities_count": entity_count,
                "modules_executed": inv.modules_executed or [],
                "started_at": inv.start_time.isoformat(),
                "completed_at": inv.end_time.isoformat() if inv.end_time else None
            }
        })
    finally:
        db.close()


@app.route('/api/v1/investigations/<inv_id>/report', methods=['GET'])
def get_investigation_report(inv_id: str):
    """
    Export investigation as JSON, CSV, or HTML.
    Query param: ?format=json|csv|html  (default: json)
    """
    fmt = request.args.get('format', 'json').lower()

    if fmt == 'json':
        content = generate_json(inv_id)
        if content is None:
            return jsonify({"status": "error", "message": "Investigation not found"}), 404
        return Response(
            content,
            mimetype='application/json',
            headers={"Content-Disposition": f'attachment; filename="tri-netra-report-{inv_id[:8]}.json"'}
        )

    elif fmt == 'csv':
        content = generate_csv(inv_id)
        if content is None:
            return jsonify({"status": "error", "message": "Investigation not found"}), 404
        return Response(
            content,
            mimetype='text/csv',
            headers={"Content-Disposition": f'attachment; filename="tri-netra-report-{inv_id[:8]}.csv"'}
        )

    elif fmt == 'html':
        content = generate_html(inv_id)
        if content is None:
            return jsonify({"status": "error", "message": "Investigation not found"}), 404
        return Response(
            content,
            mimetype='text/html',
            headers={"Content-Disposition": f'attachment; filename="tri-netra-report-{inv_id[:8]}.html"'}
        )

    else:
        return jsonify({"status": "error", "message": f"Unsupported format '{fmt}'. Use: json, csv, html"}), 400


# ─── SSE Live Stream ─────────────────────────────────────────────────────────

@app.route('/api/v1/investigations/<inv_id>/stream', methods=['GET'])
def stream_investigation(inv_id: str):
    """Server-Sent Events (SSE) live progress stream"""
    q = queue.Queue()
    engine.register_listener(inv_id, q)

    def event_stream():
        try:
            while True:
                try:
                    event_data = q.get(timeout=20)
                    yield f"data: {json.dumps(event_data)}\n\n"
                    if event_data.get("type") in ["completed", "error"]:
                        break
                except queue.Empty:
                    yield ": keep-alive\n\n"
        finally:
            engine.unregister_listener(inv_id, q)

    return Response(event_stream(), mimetype="text/event-stream")


# ─── Graph ───────────────────────────────────────────────────────────────────

@app.route('/api/v1/investigations/<inv_id>/graph', methods=['GET'])
def get_investigation_graph(inv_id: str):
    db = get_session()
    try:
        entities = db.query(Entity).filter_by(investigation_id=inv_id).all()
        relationships = db.query(EntityRelationship).filter_by(investigation_id=inv_id).all()
        cy_graph = GraphEngine.build_cytoscape_elements(entities, relationships)
        return jsonify({"status": "success", "graph": cy_graph})
    finally:
        db.close()


# ─── Modules ─────────────────────────────────────────────────────────────────

@app.route('/api/v1/modules', methods=['GET'])
def list_modules():
    mods = [{
        "id": m.module_id,
        "name": m.name,
        "description": m.description,
        "supported_inputs": m.supported_inputs
    } for m in ALL_MODULES]
    return jsonify({"status": "success", "total": len(mods), "modules": mods})


# ─── Cases ───────────────────────────────────────────────────────────────────

@app.route('/api/v1/cases', methods=['GET', 'POST'])
def handle_cases():
    db = get_session()
    try:
        if request.method == 'POST':
            data = request.get_json() or {}
            name = data.get('name', '').strip()
            if not name:
                return jsonify({"status": "error", "message": "Case name is required"}), 400
            c = Case(name=name, description=data.get('description', '').strip() or None)
            db.add(c)
            db.commit()
            return jsonify({"status": "success", "case_id": c.id, "name": c.name}), 201

        cases = db.query(Case).order_by(Case.created_at.desc()).all()
        data = [{
            "id": c.id,
            "name": c.name,
            "description": c.description,
            "status": c.status,
            "investigations_count": len(c.investigations),
            "created_at": c.created_at.isoformat()
        } for c in cases]
        return jsonify({"status": "success", "total": len(data), "data": data})
    finally:
        db.close()


@app.route('/api/v1/cases/<case_id>', methods=['GET'])
def get_case(case_id: str):
    """Get single case with its investigations."""
    db = get_session()
    try:
        c = db.query(Case).filter_by(id=case_id).first()
        if not c:
            return jsonify({"status": "error", "message": "Case not found"}), 404

        return jsonify({
            "status": "success",
            "data": {
                "id": c.id,
                "name": c.name,
                "description": c.description,
                "status": c.status,
                "created_at": c.created_at.isoformat(),
                "investigations": [{
                    "id": inv.id,
                    "target": inv.seed_value,
                    "input_type": inv.input_type,
                    "status": inv.status,
                    "risk_score": inv.risk_score,
                    "created_at": inv.start_time.isoformat()
                } for inv in c.investigations]
            }
        })
    finally:
        db.close()


if __name__ == '__main__':
    print(f"👁️ Starting Tri-Netra OSINT Advanced Platform on http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)
