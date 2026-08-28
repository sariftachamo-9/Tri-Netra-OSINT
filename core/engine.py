import asyncio
import logging
import queue
import threading
import uuid
from datetime import datetime
from typing import Dict, List, Any, Optional
from collections import defaultdict

from core.config import config
from core.database import (
    get_session, Investigation, Finding, Entity, 
    EntityRelationship, Case
)
from core.input_classifier import classify_input
from core.risk_engine import RiskEngine
from core.graph_engine import GraphEngine
from modules import ALL_MODULES

logger = logging.getLogger(__name__)

class IntelligenceEngine:
    """Async Orchestration Engine for Advanced OSINT Platform"""

    def __init__(self):
        self.modules = {m.module_id: m for m in ALL_MODULES}
        self.active_listeners = defaultdict(list)

    def register_listener(self, investigation_id: str, listener_queue: queue.Queue):
        """Add thread-safe SSE listener queue for live streaming updates"""
        self.active_listeners[investigation_id].append(listener_queue)

    def unregister_listener(self, investigation_id: str, listener_queue: queue.Queue):
        """Remove thread-safe SSE listener queue"""
        if listener_queue in self.active_listeners[investigation_id]:
            self.active_listeners[investigation_id].remove(listener_queue)

    def broadcast_event(self, investigation_id: str, event_data: Dict[str, Any]):
        """Publish update event to active Web/SSE subscribers"""
        for q in self.active_listeners[investigation_id]:
            q.put(event_data)

    def start_investigation(
        self,
        target: str,
        case_id: Optional[str] = None,
        selected_modules: Optional[List[str]] = None,
        tags: Optional[List[str]] = None
    ) -> str:
        """Initialize and trigger background investigation thread"""
        db = get_session()
        investigation_id = str(uuid.uuid4())
        input_type = classify_input(target)

        investigation = Investigation(
            id=investigation_id,
            seed_value=target,
            input_type=input_type,
            status="running",
            progress=5,
            tags=tags or [],
            case_id=case_id,
            start_time=datetime.utcnow()
        )
        db.add(investigation)

        # Seed initial entity
        seed_entity_id = str(uuid.uuid4())
        seed_entity = Entity(
            id=seed_entity_id,
            investigation_id=investigation_id,
            value=target,
            type=input_type,
            risk_score=0.0,
            attributes={"seed": True}
        )
        db.add(seed_entity)
        db.commit()
        db.close()

        # Launch dedicated background thread with its own asyncio loop
        def run_background():
            asyncio.run(self._run_pipeline(investigation_id, target, input_type, selected_modules, seed_entity_id))

        threading.Thread(target=run_background, daemon=True).start()
        return investigation_id

    async def _run_pipeline(
        self,
        investigation_id: str,
        target: str,
        input_type: str,
        selected_modules: Optional[List[str]],
        seed_entity_id: str
    ):
        db = get_session()
        try:
            # 1. Determine compatible modules (skipping image_intel for Stage 2)
            runnable = []
            for m_id, mod in self.modules.items():
                if selected_modules and m_id not in selected_modules:
                    continue
                if m_id == "image_intel":
                    continue
                if mod.supports(input_type):
                    runnable.append(mod)

            self.broadcast_event(investigation_id, {
                "type": "progress",
                "progress": 15,
                "message": f"Identified target as '{input_type}'. Executing {len(runnable)} OSINT modules..."
            })

            if not runnable:
                inv = db.query(Investigation).filter_by(id=investigation_id).first()
                if inv:
                    inv.status = "completed"
                    inv.progress = 100
                    inv.end_time = datetime.utcnow()
                    db.commit()
                return

            # 2. Execute modules concurrently
            tasks = [m.run(target, input_type) for m in runnable]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            all_findings = []
            all_entities_map = {target: seed_entity_id}

            total_mods = len(runnable)
            executed_names = []
            avatar_urls = []

            for idx, res in enumerate(results):
                mod_name = runnable[idx].name
                executed_names.append(mod_name)
                
                pct = int(15 + ((idx + 1) / total_mods) * 65)
                self.broadcast_event(investigation_id, {
                    "type": "progress",
                    "progress": pct,
                    "message": f"Completed module: {mod_name}"
                })

                if isinstance(res, dict) and res.get("status") == "success":
                    # Collect avatar urls for image intelligence
                    for f in res.get("findings", []):
                        if f.get("type") == "social_footprint":
                            avatar_urls.extend(f.get("data", {}).get("avatar_urls", []))

                    # Store findings
                    for f in res.get("findings", []):
                        finding_obj = Finding(
                            investigation_id=investigation_id,
                            finding_type=f.get("type", "general"),
                            source=f.get("source", mod_name),
                            raw_data=f.get("data", {}),
                            confidence=f.get("confidence", 1.0),
                            severity=f.get("severity", "info")
                        )
                        db.add(finding_obj)
                        all_findings.append(finding_obj)

                    # Store discovered entities
                    for e in res.get("entities", []):
                        val = e["value"]
                        if val not in all_entities_map:
                            ent_obj = Entity(
                                investigation_id=investigation_id,
                                value=val,
                                type=e["type"],
                                attributes=e.get("attributes", {})
                            )
                            db.add(ent_obj)
                            db.flush()
                            all_entities_map[val] = ent_obj.id

                    # Store relationships
                    for r in res.get("relationships", []):
                        src_val = r["source_value"]
                        tgt_val = r["target_value"]
                        if src_val in all_entities_map and tgt_val in all_entities_map:
                            rel_obj = EntityRelationship(
                                investigation_id=investigation_id,
                                source_entity_id=all_entities_map[src_val],
                                target_entity_id=all_entities_map[tgt_val],
                                relationship_type=r["relationship_type"]
                            )
                            db.add(rel_obj)

            # 3. Stage 2: Process Profile Image Intelligence if avatars found
            image_intel_mod = self.modules.get("image_intel")
            should_run_image_intel = (
                image_intel_mod and
                (not selected_modules or "image_intel" in selected_modules)
            )

            if should_run_image_intel and avatar_urls:
                self.broadcast_event(investigation_id, {
                    "type": "progress",
                    "progress": 85,
                    "message": f"Analyzing {len(avatar_urls)} profile photos for EXIF and pHash metadata..."
                })
                try:
                    res = await image_intel_mod.process_avatars(target, avatar_urls)
                    if isinstance(res, dict) and res.get("status") == "success":
                        executed_names.append(image_intel_mod.name)

                        # Store findings
                        for f in res.get("findings", []):
                            finding_obj = Finding(
                                investigation_id=investigation_id,
                                finding_type=f.get("type", "general"),
                                source=f.get("source", image_intel_mod.name),
                                raw_data=f.get("data", {}),
                                confidence=f.get("confidence", 1.0),
                                severity=f.get("severity", "info")
                            )
                            db.add(finding_obj)
                            all_findings.append(finding_obj)

                        # Store discovered entities
                        for e in res.get("entities", []):
                            val = e["value"]
                            if val not in all_entities_map:
                                ent_obj = Entity(
                                    investigation_id=investigation_id,
                                    value=val,
                                    type=e["type"],
                                    attributes=e.get("attributes", {})
                                )
                                db.add(ent_obj)
                                db.flush()
                                all_entities_map[val] = ent_obj.id

                        # Store relationships
                        for r in res.get("relationships", []):
                            src_val = r["source_value"]
                            tgt_val = r["target_value"]
                            if src_val in all_entities_map and tgt_val in all_entities_map:
                                rel_obj = EntityRelationship(
                                    investigation_id=investigation_id,
                                    source_entity_id=all_entities_map[src_val],
                                    target_entity_id=all_entities_map[tgt_val],
                                    relationship_type=r["relationship_type"]
                                )
                                db.add(rel_obj)
                except Exception as e:
                    logger.error(f"Image Intel execution failed: {e}")

            # 4. Calculate Risk Score & Finalize
            risk_score = RiskEngine.calculate_investigation_risk(all_findings)
            inv = db.query(Investigation).filter_by(id=investigation_id).first()
            if inv:
                inv.status = "completed"
                inv.progress = 100
                inv.risk_score = risk_score
                inv.modules_executed = executed_names
                inv.end_time = datetime.utcnow()
                db.commit()

            self.broadcast_event(investigation_id, {
                "type": "completed",
                "progress": 100,
                "risk_score": risk_score,
                "message": f"Investigation finished. Final Threat Risk Score: {risk_score}/100"
            })

        except Exception as e:
            logger.error(f"Pipeline error: {e}")
            inv = db.query(Investigation).filter_by(id=investigation_id).first()
            if inv:
                inv.status = "failed"
                inv.summary = str(e)
                db.commit()
            self.broadcast_event(investigation_id, {"type": "error", "message": str(e)})
        finally:
            db.close()

engine = IntelligenceEngine()
