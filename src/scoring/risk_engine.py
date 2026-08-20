from typing import Dict, Any, Tuple
from src.config import SCORE_LOW_MAX, SCORE_MEDIUM_MAX, SCORE_HIGH_MAX

RULE_BASE_SCORES = {
    "AUTH-001": 65,
    "AUTH-002": 75,
    "AUTH-003": 85,
    "AUTH-004": 70,
    "AUTH-005": 40,
}

class RiskEngine:
    @staticmethod
    def calculate_risk(alert: Dict[str, Any]) -> Tuple[int, str, list]:
        rule_id = alert.get("rule_id", "AUTH-000")
        base_score = RULE_BASE_SCORES.get(rule_id, 30)
        
        modifiers = 0
        factors = [f"Base score for rule {rule_id}: {base_score}"]

        affected = alert.get("affected_accounts", 1)
        if affected > 5:
            modifiers += 15
            factors.append(f"High number of targeted accounts ({affected}): +15")
        elif affected > 1:
            modifiers += 5
            factors.append(f"Multiple targeted accounts ({affected}): +5")

        events = alert.get("event_count", 1)
        if events > 15:
            modifiers += 10
            factors.append(f"High event volume ({events} events): +10")

        final_score = min(100, max(0, base_score + modifiers))

        if final_score <= SCORE_LOW_MAX:
            severity = "LOW"
        elif final_score <= SCORE_MEDIUM_MAX:
            severity = "MEDIUM"
        elif final_score <= SCORE_HIGH_MAX:
            severity = "HIGH"
        else:
            severity = "CRITICAL"

        return final_score, severity, factors

    @classmethod
    def enrich_alerts(cls, alerts: list) -> list:
        enriched = []
        for alert in alerts:
            score, severity, factors = cls.calculate_risk(alert)
            alert_copy = alert.copy()
            alert_copy["risk_score"] = score
            alert_copy["severity"] = severity
            alert_copy["risk_factors"] = factors
            alert_copy["recommended_next_step"] = (
                "Escalate to L2 SOC Analyst for immediate triage" if severity in ["HIGH", "CRITICAL"]
                else "Monitor user activity and verify credentials with account owner"
            )
            enriched.append(alert_copy)
        return enriched
