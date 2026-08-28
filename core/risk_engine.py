from typing import List
from core.database import Finding

SEVERITY_WEIGHTS = {
    "critical": 35.0,
    "high": 20.0,
    "medium": 10.0,
    "low": 5.0,
    "info": 1.0
}

class RiskEngine:
    """Calculates threat risk scores for targets and investigations"""

    @staticmethod
    def calculate_investigation_risk(findings: List[Finding]) -> float:
        """
        Calculate composite risk score between 0.0 and 100.0
        based on finding severities and source confidence.
        """
        if not findings:
            return 0.0

        total_weight = 0.0
        for f in findings:
            weight = SEVERITY_WEIGHTS.get(f.severity.lower(), 1.0)
            confidence = f.confidence if f.confidence is not None else 1.0
            total_weight += weight * confidence

        # Logarithmic-like scaling cap at 100.0
        risk_score = min(100.0, total_weight)
        return round(risk_score, 1)
