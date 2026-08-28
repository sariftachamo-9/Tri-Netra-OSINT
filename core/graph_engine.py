from typing import List, Dict, Any, Tuple
from core.database import Entity, EntityRelationship

class GraphEngine:
    """Graph correlation and visualization builder"""

    @staticmethod
    def build_cytoscape_elements(entities: List[Entity], relationships: List[EntityRelationship]) -> Dict[str, Any]:
        """Convert database entities & relationships into Cytoscape.js format"""
        nodes = []
        edges = []

        seen_nodes = set()
        for entity in entities:
            if entity.id not in seen_nodes:
                seen_nodes.add(entity.id)
                nodes.append({
                    "data": {
                        "id": entity.id,
                        "label": entity.value,
                        "type": entity.type,
                        "risk_score": entity.risk_score or 0.0,
                        "attributes": entity.attributes or {}
                    }
                })

        seen_edges = set()
        for rel in relationships:
            edge_key = f"{rel.source_entity_id}->{rel.target_entity_id}:{rel.relationship_type}"
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                edges.append({
                    "data": {
                        "id": rel.id,
                        "source": rel.source_entity_id,
                        "target": rel.target_entity_id,
                        "label": rel.relationship_type,
                        "confidence": rel.confidence or 1.0
                    }
                })

        return {
            "nodes": nodes,
            "edges": edges
        }

    @staticmethod
    def calculate_centrality(entities: List[Entity], relationships: List[EntityRelationship]) -> Dict[str, int]:
        """Calculate degree centrality for nodes in investigation"""
        degrees: Dict[str, int] = {e.id: 0 for e in entities}
        for rel in relationships:
            if rel.source_entity_id in degrees:
                degrees[rel.source_entity_id] += 1
            if rel.target_entity_id in degrees:
                degrees[rel.target_entity_id] += 1
        return degrees
